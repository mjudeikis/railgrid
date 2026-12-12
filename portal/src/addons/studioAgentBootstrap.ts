import { authFetch } from '@/auth/session'

export const DEFAULT_WORKSPACE_AGENT = 'workspace-assistant'
export const APP_BUILDER_ROLE = 'railgrid:app-builder'

const AGENTS_API = 'apis/agents.ai.railgrid.ai/v1alpha1/agents'
const MODELS_API = 'apis/ai.railgrid.ai/v1alpha1/models'
const CLUSTER_ROLE_BINDINGS_API = 'apis/rbac.authorization.k8s.io/v1/clusterrolebindings'
const SA_PREFIX = 'agent'
const SA_UID_LEN = 10
const DNS1123_SUBDOMAIN_MAX = 253

interface KubeList<T> {
  items?: T[]
}

interface ModelItem {
  metadata?: { name?: string }
  spec?: { default?: boolean }
  status?: { default?: boolean; conditions?: { type?: string; status?: string }[] }
}

interface AgentItem {
  metadata?: { name?: string; uid?: string }
  spec?: { runtime?: { type?: string; model?: { modelRef?: { name?: string } } } }
  status?: {
    serviceAccount?: { namespace?: string; name?: string }
    conditions?: { type?: string; status?: string }[]
  }
}

interface RbacSubject {
  kind: string
  namespace?: string
  name: string
}

interface ClusterRoleBindingItem {
  apiVersion?: string
  kind?: string
  metadata?: { name?: string; resourceVersion?: string; labels?: Record<string, string>; ownerReferences?: unknown[] }
  roleRef?: { apiGroup: string; kind: string; name: string }
  subjects?: RbacSubject[]
}

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

function sha256HexFallback(bytes: Uint8Array): string {
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64
  const buf = new Uint8Array(paddedLen)
  buf.set(bytes)
  buf[bytes.length] = 0x80
  const bitLen = bytes.length * 8
  const view = new DataView(buf.buffer)
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false)
  view.setUint32(paddedLen - 4, bitLen >>> 0, false)

  const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
  const w = new Uint32Array(64)
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n))

  for (let i = 0; i < paddedLen; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false)
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3)
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10)
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0
    }
    let [a, b, c, d, e, f, g, hh] = h
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
      const ch = (e & f) ^ (~e & g)
      const temp1 = (hh + S1 + ch + SHA256_K[t] + w[t]) >>> 0
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
      const maj = (a & b) ^ (a & c) ^ (b & c)
      const temp2 = (S0 + maj) >>> 0
      hh = g; g = f; f = e; e = (d + temp1) >>> 0
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0
  }
  return h.map(v => v.toString(16).padStart(8, '0')).join('')
}

/**
 * Computes the deterministic ServiceAccount name produced by
 * pkg/addons/sdk/workloadidentity.Name("agent", agentName, uid).
 */
export async function agentServiceAccountName(agentName: string, uid: string): Promise<string> {
  if (!agentName || !uid) return ''
  const bytes = new TextEncoder().encode(uid)
  let hex = ''
  if (globalThis.crypto?.subtle?.digest) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes)
    hex = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
  } else {
    hex = sha256HexFallback(bytes)
  }
  const suffix = hex.slice(0, SA_UID_LEN)
  const room = DNS1123_SUBDOMAIN_MAX - SA_PREFIX.length - suffix.length - 2
  const owner = agentName.length > room ? agentName.slice(0, room).replace(/[-.]+$/, '') : agentName
  return `${SA_PREFIX}-${owner}-${suffix}`
}

export function agentAppBuilderBindingName(agentName: string): string {
  const prefix = 'agent-'
  const suffix = '-app-builder'
  const room = DNS1123_SUBDOMAIN_MAX - prefix.length - suffix.length
  const owner = agentName.length > room ? agentName.slice(0, room).replace(/[-.]+$/, '') : agentName
  return `${prefix}${owner}${suffix}`
}

function sameSubject(a: RbacSubject, b: RbacSubject): boolean {
  return a.kind === b.kind && a.name === b.name && (a.namespace ?? '') === (b.namespace ?? '')
}

/**
 * Binds `railgrid:app-builder` to the agent's ServiceAccount using the
 * signed-in user's credentials so kcp's RBAC escalation check applies.
 */
export async function grantAppBuilderRole(
  cluster: string,
  agent: { name: string; uid?: string; serviceAccount?: { namespace?: string; name?: string } },
): Promise<boolean> {
  if (!cluster || !agent.name) return false
  const saNamespace = agent.serviceAccount?.namespace || 'default'
  const saName = agent.serviceAccount?.name || (agent.uid ? await agentServiceAccountName(agent.name, agent.uid) : '')
  if (!saName) return false

  const bindingName = agentAppBuilderBindingName(agent.name)
  const bindingsURL = `/clusters/${encodeURIComponent(cluster)}/${CLUSTER_ROLE_BINDINGS_API}`
  const subject: RbacSubject = { kind: 'ServiceAccount', namespace: saNamespace, name: saName }
  const ownerReferences = agent.uid
    ? [{ apiVersion: 'agents.ai.railgrid.ai/v1alpha1', kind: 'Agent', name: agent.name, uid: agent.uid }]
    : undefined
  const agentLabel = agent.name.slice(0, 63).replace(/[-_.]+$/, '')

  try {
    const createResp = await authFetch(bindingsURL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        apiVersion: 'rbac.authorization.k8s.io/v1',
        kind: 'ClusterRoleBinding',
        metadata: {
          name: bindingName,
          ...(agentLabel ? { labels: { 'agents.ai.railgrid.ai/agent': agentLabel } } : {}),
          ...(ownerReferences ? { ownerReferences } : {}),
        },
        roleRef: {
          apiGroup: 'rbac.authorization.k8s.io',
          kind: 'ClusterRole',
          name: APP_BUILDER_ROLE,
        },
        subjects: [subject],
      }),
    })
    if (createResp.ok) return true
    if (createResp.status !== 409) return false

    const itemURL = `${bindingsURL}/${encodeURIComponent(bindingName)}`
    const getResp = await authFetch(itemURL)
    if (!getResp.ok) return false
    const existing = (await getResp.json()) as ClusterRoleBindingItem
    if (existing.roleRef?.kind !== 'ClusterRole' || existing.roleRef?.name !== APP_BUILDER_ROLE) {
      return false
    }
    const existingOwners = existing.metadata?.ownerReferences ?? []
    const hasStalePredecessorOwner = Boolean(agent.uid) && existingOwners.some(ref => {
      const owner = ref as { kind?: string; name?: string; uid?: string }
      return owner.kind === 'Agent' && owner.name === agent.name && Boolean(owner.uid) && owner.uid !== agent.uid
    })
    const existingSubjects = existing.subjects ?? []
    const nextSubjects = hasStalePredecessorOwner
      ? [subject]
      : existingSubjects.some(s => sameSubject(s, subject))
        ? existingSubjects
        : [...existingSubjects, subject]
    const nextOwnerRefs = hasStalePredecessorOwner
      ? ownerReferences
      : existingOwners.length
        ? existingOwners
        : ownerReferences
    const putResp = await authFetch(itemURL, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...existing,
        apiVersion: 'rbac.authorization.k8s.io/v1',
        kind: 'ClusterRoleBinding',
        metadata: {
          ...existing.metadata,
          ...(nextOwnerRefs ? { ownerReferences: nextOwnerRefs } : {}),
        },
        subjects: nextSubjects,
      }),
    })
    return putResp.ok
  } catch {
    return false
  }
}

function pickModelName(items: ModelItem[]): string | null {
  const ready = items.filter(m =>
    m.status?.conditions?.some(c => c.type === 'Ready' && c.status === 'True'),
  )
  const pool = ready.length ? ready : items
  const def = pool.find(m => m.status?.default || m.spec?.default)
  return def?.metadata?.name || pool[0]?.metadata?.name || null
}

export async function findDefaultWorkspaceModel(cluster: string): Promise<string | null> {
  if (!cluster) return null
  try {
    const modelsResp = await authFetch(`/clusters/${encodeURIComponent(cluster)}/${MODELS_API}`)
    if (!modelsResp.ok) return null
    const data = (await modelsResp.json()) as KubeList<ModelItem>
    return data.items?.length ? pickModelName(data.items) : null
  } catch {
    return null
  }
}

export async function syncWorkspaceAssistantModel(cluster: string): Promise<boolean> {
  if (!cluster) return false
  const agentURL = `/clusters/${encodeURIComponent(cluster)}/${AGENTS_API}/${DEFAULT_WORKSPACE_AGENT}`
  try {
    const resp = await authFetch(agentURL)
    if (!resp.ok) return false
    const agent = (await resp.json()) as AgentItem
    const currentRef = agent.spec?.runtime?.model?.modelRef?.name ?? ''
    const modelUsableFalse = agent.status?.conditions?.some(
      c => c.type === 'ModelUsable' && c.status === 'False',
    )
    if (currentRef !== 'default' && !modelUsableFalse) return false

    const realModel = await findDefaultWorkspaceModel(cluster)
    if (!realModel || realModel === 'default' || realModel === currentRef) return false

    const patchResp = await authFetch(agentURL, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/merge-patch+json' },
      body: JSON.stringify({
        spec: {
          runtime: {
            model: {
              modelRef: { name: realModel },
            },
          },
        },
      }),
    })
    return patchResp.ok
  } catch {
    return false
  }
}

export async function ensureWorkspaceAgent(
  cluster: string,
  existingAgents: readonly { name: string }[],
  preferred?: string,
): Promise<string> {
  if (preferred && existingAgents.some(a => a.name === preferred)) {
    if (preferred === DEFAULT_WORKSPACE_AGENT) {
      await syncWorkspaceAssistantModel(cluster)
    }
    return preferred
  }
  if (existingAgents.length > 0 && existingAgents[0].name) {
    if (existingAgents[0].name === DEFAULT_WORKSPACE_AGENT) {
      await syncWorkspaceAssistantModel(cluster)
    }
    return existingAgents[0].name
  }

  const agentsURL = `/clusters/${encodeURIComponent(cluster)}/${AGENTS_API}`
  const listResp = await authFetch(agentsURL)
  if (listResp.ok) {
    const data = (await listResp.json()) as KubeList<{ metadata?: { name?: string } }>
    const found = data.items?.find(item => !!item.metadata?.name)?.metadata?.name
    if (found) {
      if (found === DEFAULT_WORKSPACE_AGENT) {
        await syncWorkspaceAssistantModel(cluster)
      }
      return found
    }
  }

  const modelName = (await findDefaultWorkspaceModel(cluster)) || 'default'

  const createResp = await authFetch(agentsURL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      apiVersion: 'agents.ai.railgrid.ai/v1alpha1',
      kind: 'Agent',
      metadata: { name: DEFAULT_WORKSPACE_AGENT },
      spec: {
        displayName: 'Workspace Assistant',
        description: 'Default conversational assistant for this workspace.',
        runtime: {
          type: 'Model',
          model: { modelRef: { name: modelName } },
        },
      },
    }),
  })

  if (createResp.ok) {
    try {
      const created = (await createResp.json()) as AgentItem
      await grantAppBuilderRole(cluster, {
        name: created.metadata?.name || DEFAULT_WORKSPACE_AGENT,
        uid: created.metadata?.uid,
        serviceAccount: created.status?.serviceAccount,
      })
    } catch {
      // Best-effort: workspace-assistant still exists even if role grant fails or response is non-JSON.
    }
    return DEFAULT_WORKSPACE_AGENT
  }
  if (createResp.status === 409) {
    await syncWorkspaceAssistantModel(cluster)
    return DEFAULT_WORKSPACE_AGENT
  }

  let detail = `HTTP ${createResp.status}`
  try {
    const errBody = (await createResp.json()) as { message?: string }
    if (errBody.message) detail = errBody.message
  } catch {
    // Keep status fallback.
  }
  throw new Error(`Could not create Workspace Assistant (${detail}).`)
}
