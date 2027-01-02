import { parentPort } from 'node:worker_threads'
import jsonata from 'jsonata'

parentPort.postMessage({ ready: true })

parentPort.on('message', async (job) => {
  try {
    const expr = jsonata(job.expression, {
      timeout: job.timeoutMs,
      stack: 512,
      sequence: 10000,
    })
    const result = await expr.evaluate(job.payload)
    const serialized = JSON.stringify(result)
    if (serialized === undefined) {
      parentPort.postMessage({ id: job.id, ok: false, error: 'empty_result' })
    } else if (Buffer.byteLength(serialized, 'utf8') > job.maxOutputBytes) {
      parentPort.postMessage({ id: job.id, ok: false, error: 'output_too_large' })
    } else {
      parentPort.postMessage({ id: job.id, ok: true, value: JSON.parse(serialized) })
    }
  } catch {
    parentPort.postMessage({ id: job.id, ok: false, error: 'evaluation_failed' })
  }
})
