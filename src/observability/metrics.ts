const DURATION_BUCKETS_MS = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000]

const SAFE_LABEL_VALUE_RE = /^[a-z0-9_.:-]{1,40}$/i

function sanitizeLabel(value: string | undefined): string {
  if (!value) return 'unknown'
  const cleaned = value.trim().toLowerCase()
  return SAFE_LABEL_VALUE_RE.test(cleaned) ? cleaned : 'other'
}

interface HistogramState {
  buckets: number[]
  sum: number
  count: number
}

export class MetricsRegistry {
  private readonly counters = new Map<string, number>()
  private readonly histograms = new Map<string, HistogramState>()
  private queueDepth = 0
  private deadLetterDepth = 0

  incCounter(name: string, labels?: Record<string, string>, delta = 1): void {
    const key = formatMetricKey(name, labels)
    this.counters.set(key, (this.counters.get(key) ?? 0) + delta)
  }

  getCounter(name: string, labels?: Record<string, string>): number {
    return this.counters.get(formatMetricKey(name, labels)) ?? 0
  }

  observeDuration(name: string, durationMs: number): void {
    const safe = Math.max(0, Number.isFinite(durationMs) ? durationMs : 0)
    let state = this.histograms.get(name)
    if (!state) {
      state = {
        buckets: Array<number>(DURATION_BUCKETS_MS.length).fill(0),
        sum: 0,
        count: 0,
      }
      this.histograms.set(name, state)
    }
    state.sum += safe
    state.count += 1
    for (let i = 0; i < DURATION_BUCKETS_MS.length; i += 1) {
      if (safe <= DURATION_BUCKETS_MS[i]) {
        state.buckets[i] += 1
      }
    }
  }

  setQueueDepth(depth: number): void {
    this.queueDepth = Math.max(0, Math.floor(Number.isFinite(depth) ? depth : 0))
  }

  setDeadLetterDepth(depth: number): void {
    this.deadLetterDepth = Math.max(0, Math.floor(Number.isFinite(depth) ? depth : 0))
  }

  getHistogramSnapshot(name: string): { count: number; sum: number } {
    const state = this.histograms.get(name)
    return state ? { count: state.count, sum: state.sum } : { count: 0, sum: 0 }
  }

  formatPrometheus(): string {
    const lines: string[] = [
      '# HELP driftheal_queue_depth Number of events waiting to be processed or retried.',
      '# TYPE driftheal_queue_depth gauge',
      `driftheal_queue_depth ${this.queueDepth}`,
      '# HELP driftheal_dlq_depth Number of events waiting in the dead-letter queue.',
      '# TYPE driftheal_dlq_depth gauge',
      `driftheal_dlq_depth ${this.deadLetterDepth}`,
    ]

    const sortedCounters = Array.from(this.counters.entries()).sort(([a], [b]) => a.localeCompare(b))
    const emittedHelp = new Set<string>()
    for (const [key, value] of sortedCounters) {
      const baseName = key.split('{')[0]
      if (!emittedHelp.has(baseName)) {
        emittedHelp.add(baseName)
        lines.push(`# TYPE ${baseName} counter`)
      }
      lines.push(`${key} ${value}`)
    }

    for (const [name, state] of Array.from(this.histograms.entries()).sort(([a], [b]) => a.localeCompare(b))) {
      lines.push(`# TYPE ${name} histogram`)
      for (let i = 0; i < DURATION_BUCKETS_MS.length; i += 1) {
        lines.push(`${name}_bucket{le="${DURATION_BUCKETS_MS[i]}"} ${state.buckets[i]}`)
      }
      lines.push(`${name}_bucket{le="+Inf"} ${state.count}`)
      lines.push(`${name}_sum ${state.sum.toFixed(2)}`)
      lines.push(`${name}_count ${state.count}`)
    }

    return `${lines.join('\n')}\n`
  }

  reset(): void {
    this.counters.clear()
    this.histograms.clear()
    this.queueDepth = 0
    this.deadLetterDepth = 0
  }
}

function formatMetricKey(name: string, labels?: Record<string, string>): string {
  if (!labels || Object.keys(labels).length === 0) return name
  // Only allow bounded low-cardinality labels; drop any unexpected label key.
  const ALLOWED = new Set(['provider', 'outcome', 'error_code', 'mode'])
  const parts = Object.entries(labels)
    .filter(([k]) => ALLOWED.has(k))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}="${sanitizeLabel(v)}"`)
  return parts.length > 0 ? `${name}{${parts.join(',')}}` : name
}

export const defaultMetrics = new MetricsRegistry()
