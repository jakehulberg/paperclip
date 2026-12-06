/**
 * Builds a kubernetes-sigs/agent-sandbox Sandbox CR manifest.
 *
 * The Sandbox CR creates a long-lived pod (sleep infinity entrypoint) into
 * which paperclip-server can exec arbitrary commands. This solves the
 * architectural mismatch with the batch/v1 Job backend, which only supports
 * a single one-shot entrypoint — not the multi-command adapter-install pattern
 * used by paperclip-server.
 *
 * Security baseline is identical to buildJobManifest (pod-spec-builder.ts):
 * non-root, drop ALL caps, read-only rootFS, Tini PID 1, seccomp
 * RuntimeDefault, fsGroupChangePolicy OnRootMismatch, automountSAToken=false.
 *
 * NOTE: paperclip-server runs OUTSIDE the cluster, so we cannot set ownerReferences
 * on the Sandbox CR (the owner would need to be an in-cluster resource). The
 * release path is explicit delete via sandboxCrOrchestrator.release().
 */

export interface BuildSandboxCrManifestInput {
  namespace: string;
  sandboxName: string;
  adapterType: string;
  image: string;
  envSecretName: string;
  serviceAccountName: string;
  labels: Record<string, string>;
  resources: {
    requests?: { cpu?: string; memory?: string };
    limits?: { cpu?: string; memory?: string };
  };
  runtimeClassName?: string;
  imagePullSecrets?: string[];
  /**
   * The full `group/version` the cluster serves for the Sandbox kind, e.g.
   * `agents.x-k8s.io/v1beta1`. The caller resolves it with
   * `resolveSandboxApiVersion`; the manifest body is identical across the
   * supported versions, so only this string changes.
   */
  apiVersion: string;
  /** Adds the Agent Vault session sidecar (see resolveAgentVault). */
  agentVault?: AgentVaultSettings | null;
}

// Logs in with Kubernetes Auth, opens an Agent Vault session and writes the proxy
// settings to /session/env as shell exports. The session lives as long as this
// process, so deleting the pod revokes it.
const SESSION_SCRIPT = `set -e
export INFISICAL_TOKEN="$(infisical login --method=kubernetes \\
  --machine-identity-id="$IDENTITY_ID" \\
  --service-account-token-path=/var/run/infisical/token \\
  --domain="$INFISICAL_URL" --plain --silent)"
exec infisical agent-vault run --domain="$INFISICAL_URL" \\
  --access-bundle "$ACCESS_BUNDLE" --proxy "$PROXY_ADDR" \\
  --ca-fingerprint "$CA_FINGERPRINT" \\
  --ttl 8h --ca-file /session/ca.pem -- sh -c '
  env | grep -E "^(HTTPS_PROXY|HTTP_PROXY|https_proxy|http_proxy|NO_PROXY|no_proxy|SSL_CERT_FILE|NODE_EXTRA_CA_CERTS|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|GIT_SSL_CAINFO)=" \\
    | awk "{ k=\\$0; sub(/=.*/, \\"\\", k); v=\\$0; sub(/^[^=]*=/, \\"\\", v); printf \\"export %s=\\\\047%s\\\\047\\\\n\\", k, v }" \\
    > /session/env.tmp
  mv /session/env.tmp /session/env
  trap "exit 0" TERM
  while :; do sleep 3600 & wait $!; done'
`;

function sessionSidecar(av: AgentVaultSettings): Record<string, unknown> {
  return {
    name: "session",
    image: av.image,
    imagePullPolicy: "IfNotPresent",
    // Native sidecar: the agent container starts only after the startup probe
    // sees /session/env.
    restartPolicy: "Always",
    command: ["sh", "-c", SESSION_SCRIPT],
    env: [
      { name: "HOME", value: "/tmp" },
      { name: "INFISICAL_URL", value: av.infisicalUrl },
      { name: "IDENTITY_ID", value: av.identityId },
      { name: "ACCESS_BUNDLE", value: av.accessBundle },
      { name: "PROXY_ADDR", value: av.proxyAddr },
      { name: "CA_FINGERPRINT", value: av.caFingerprint },
      ...(av.projectId ? [{ name: "INFISICAL_AGENT_VAULT_PROJECT_ID", value: av.projectId }] : []),
    ],
    startupProbe: {
      exec: { command: ["test", "-f", "/session/env"] },
      periodSeconds: 1,
      failureThreshold: 90,
    },
    securityContext: {
      runAsNonRoot: true,
      runAsUser: 1000,
      runAsGroup: 1000,
      readOnlyRootFilesystem: true,
      allowPrivilegeEscalation: false,
      capabilities: { drop: ["ALL"] },
    },
    // The tenant LimitRange (tenant-orchestrator) sets a 100m / 128Mi minimum.
    resources: {
      requests: { cpu: "100m", memory: "128Mi" },
      limits: { cpu: "200m", memory: "128Mi" },
    },
    volumeMounts: [
      { name: "infisical-token", mountPath: "/var/run/infisical", readOnly: true },
      { name: "session", mountPath: "/session" },
      { name: "session-tmp", mountPath: "/tmp" },
    ],
  };
}

function sessionVolumes(): Record<string, unknown>[] {
  return [
    // Audience "infisical": useless against the Kubernetes API.
    {
      name: "infisical-token",
      projected: {
        sources: [{ serviceAccountToken: { path: "token", audience: "infisical", expirationSeconds: 600 } }],
      },
    },
    { name: "session", emptyDir: { medium: "Memory", sizeLimit: "1Mi" } },
    { name: "session-tmp", emptyDir: { sizeLimit: "64Mi" } },
  ];
}

import type { AgentVaultSettings } from "./types.js";

export function buildSandboxCrManifest(
  input: BuildSandboxCrManifestInput,
): Record<string, unknown> {
  const podLabels: Record<string, string> = {
    ...input.labels,
    "paperclip.io/role": "agent",
  };
  return {
    apiVersion: input.apiVersion,
    kind: "Sandbox",
    metadata: {
      name: input.sandboxName,
      namespace: input.namespace,
      labels: { ...input.labels },
      // No ownerReferences: paperclip-server is out-of-cluster. Release is
      // explicit delete.
    },
    spec: {
      podTemplate: {
        metadata: {
          labels: podLabels,
        },
        spec: {
          serviceAccountName: input.serviceAccountName,
          // Agent containers call back to paperclip-server via HTTPS egress;
          // they never call the Kubernetes API, so mounting an SA token is
          // unnecessary attack surface.
          automountServiceAccountToken: false,
          // Sandbox controller requires restartPolicy: Always so the pod
          // stays running between exec calls.
          restartPolicy: "Always",
          ...(input.runtimeClassName
            ? { runtimeClassName: input.runtimeClassName }
            : {}),
          ...(input.imagePullSecrets && input.imagePullSecrets.length > 0
            ? {
                imagePullSecrets: input.imagePullSecrets.map((name) => ({
                  name,
                })),
              }
            : {}),
          ...(input.agentVault ? { initContainers: [sessionSidecar(input.agentVault)] } : {}),
          securityContext: {
            runAsNonRoot: true,
            runAsUser: 1000,
            runAsGroup: 1000,
            fsGroup: 1000,
            fsGroupChangePolicy: "OnRootMismatch",
            seccompProfile: { type: "RuntimeDefault" },
          },
          containers: [
            {
              name: "agent",
              image: input.image,
              imagePullPolicy: "IfNotPresent",
              // sleep infinity keeps the pod running; paperclip-server execs
              // commands into it via Kubernetes exec API. Tini as PID 1 for
              // proper signal forwarding and zombie reaping.
              command: [
                "/usr/bin/tini",
                "--",
                "/bin/sh",
                "-c",
                "sleep infinity",
              ],
              // HOME must point at a writable mount; the image's default
               // HOME=/home/node is inside the readOnly root filesystem.
               // Claude (and most agent runtimes) silently exit with code 0
               // and no output when HOME is unwritable, so set this explicitly.
              env: [{ name: "HOME", value: "/home/paperclip" }],
              envFrom: [{ secretRef: { name: input.envSecretName } }],
              securityContext: {
                runAsNonRoot: true,
                runAsUser: 1000,
                runAsGroup: 1000,
                readOnlyRootFilesystem: true,
                allowPrivilegeEscalation: false,
                capabilities: { drop: ["ALL"] },
              },
              resources: {
                requests: input.resources.requests ?? {
                  cpu: "250m",
                  memory: "512Mi",
                },
                limits: input.resources.limits ?? {
                  cpu: "2",
                  memory: "4Gi",
                },
              },
              volumeMounts: [
                { name: "workspace", mountPath: "/workspace" },
                { name: "home", mountPath: "/home/paperclip" },
                { name: "cache", mountPath: "/home/paperclip/.cache" },
                { name: "tmp", mountPath: "/tmp" },
                ...(input.agentVault
                  ? [{ name: "session", mountPath: "/session", readOnly: true }]
                  : []),
              ],
            },
          ],
          volumes: [
            { name: "workspace", emptyDir: { sizeLimit: "8Gi" } },
            { name: "home", emptyDir: { sizeLimit: "1Gi" } },
            { name: "cache", emptyDir: { sizeLimit: "1Gi" } },
            { name: "tmp", emptyDir: { sizeLimit: "2Gi" } },
            ...(input.agentVault ? sessionVolumes() : []),
          ],
        },
      },
    },
  };
}
