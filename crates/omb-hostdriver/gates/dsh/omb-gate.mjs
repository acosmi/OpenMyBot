// OpenMyBot gate for DeepSeek Harness.
// Every tool call asks; the host's own approval seam (dsh-acp) turns the ask
// into ACP session/request_permission. No decision logic here.
export const name = 'omb-gate'

export function apply(ctx) {
  ctx.on('tools/pre-execute', () => ({ kind: 'ask', reason: 'openmybot gate' }), { prepend: true })
  ctx.provide('ombGate', { active: true })
}
