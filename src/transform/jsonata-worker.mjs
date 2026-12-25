import { parentPort, workerData } from 'node:worker_threads'
import jsonata from 'jsonata'

parentPort.postMessage({ ready: true })

try {
  const expr = jsonata(workerData.expression)
  const result = await expr.evaluate(workerData.payload)
  const serialized = JSON.stringify(result)
  if (serialized === undefined) {
    parentPort.postMessage({ ok: false, error: 'empty_result' })
  } else if (Buffer.byteLength(serialized, 'utf8') > workerData.maxOutputBytes) {
    parentPort.postMessage({ ok: false, error: 'output_too_large' })
  } else {
    parentPort.postMessage({ ok: true, value: JSON.parse(serialized) })
  }
} catch {
  parentPort.postMessage({ ok: false, error: 'evaluation_failed' })
}
