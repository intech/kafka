import { ok, rejects, strictEqual } from 'node:assert'
import { duplexPair } from 'node:stream'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import {
  AuthenticationError,
  baseOptionsValidator,
  Connection,
  type ConnectionOptions,
  NetworkError,
  SASLMechanisms,
  TimeoutError,
  Writer
} from '../../src/index.ts'

function createConnection (t: TestContext, options: ConnectionOptions) {
  const [socket, broker] = duplexPair()
  const connection = new Connection('test', { requestTimeout: 50, socketFactory: () => socket, ...options })
  t.after(async () => {
    socket.destroy()
    broker.destroy()
    await connection.close()
  })
  return { connection, broker }
}

function send (connection: Connection): Promise<number> {
  return new Promise((resolve, reject) => {
    connection.send(
      0,
      0,
      () => Writer.create(),
      (_correlationId, _apiKey, _apiVersion, reader) => reader.readInt32(),
      false,
      false,
      (error, value) => (error ? reject(error) : resolve(value!))
    )
  })
}

for (const enforceRequestTimeout of [undefined, true]) {
  test(`Connection times out unanswered requests with enforceRequestTimeout=${enforceRequestTimeout}`, { timeout: 3000 }, async t => {
    const { connection, broker } = createConnection(t, { enforceRequestTimeout })
    broker.resume()
    await connection.connect('localhost', 9092)
    await rejects(send(connection), TimeoutError)
  })
}

test('Connection accepts a late response when request timeouts are disabled', { timeout: 3000 }, async t => {
  const { connection, broker } = createConnection(t, { enforceRequestTimeout: false })
  await connection.connect('localhost', 9092)
  broker.once('data', async (data: Buffer) => {
    await sleep(100)
    broker.write(Writer.create().appendInt32(data.readInt32BE(8)).appendInt32(42).prependLength().buffer)
  })
  strictEqual(await send(connection), 42)

  broker.once('data', () => connection.socket.destroy())
  await rejects(send(connection), NetworkError)
})

test('Disabling request timeouts preserves the connection deadline', { timeout: 3000 }, async () => {
  const connection = new Connection('test', {
    connectTimeout: 50,
    enforceRequestTimeout: false,
    socketFactory: () => new Promise(() => {})
  })
  await rejects(async () => connection.connect('localhost', 9092), TimeoutError)
})

test('Disabling request timeouts preserves the SASL handshake deadline', { timeout: 3000 }, async t => {
  const { connection, broker } = createConnection(t, {
    enforceRequestTimeout: false,
    sasl: { mechanism: SASLMechanisms.PLAIN, username: 'test', password: 'test' }
  })
  // Answer the ApiVersions probe, then leave SaslHandshake pending.
  broker.once('data', (data: Buffer) => {
    const response = Writer.create().appendInt32(data.readInt32BE(8)).appendInt16(0)
      .appendInt8(1).appendInt32(0).appendTaggedFields().prependLength()
    broker.write(response.buffer)
  })
  await rejects(async () => connection.connect('localhost', 9092), (error: Error) => {
    ok(error instanceof NetworkError)
    ok(error.cause instanceof AuthenticationError)
    ok(error.cause.cause instanceof TimeoutError)
    strictEqual(error.cause.cause.message, 'Request timed out')
    return true
  })
})

test('enforceRequestTimeout validation', () => {
  const options = { clientId: 'test', bootstrapBrokers: ['localhost:9092'] }
  for (const enforceRequestTimeout of [undefined, true, false]) {
    strictEqual(baseOptionsValidator({ ...options, enforceRequestTimeout }), true)
  }
  for (const enforceRequestTimeout of [null, 0, 'false']) {
    strictEqual(baseOptionsValidator({ ...options, enforceRequestTimeout }), false)
    ok(baseOptionsValidator.errors?.some(error => error.instancePath === '/enforceRequestTimeout'))
  }
})
