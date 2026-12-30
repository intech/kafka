import { deepStrictEqual, ok, rejects, strictEqual } from 'node:assert'
import { once } from 'node:events'
import { duplexPair } from 'node:stream'
import { test, type TestContext } from 'node:test'
import { apiVersionsV3, saslAuthenticateV2, saslHandshakeV1 } from '../../src/apis/index.ts'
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

function send (connection: Connection, onComplete?: () => void): Promise<number> {
  return new Promise((resolve, reject) => {
    connection.send(
      0,
      0,
      () => Writer.create(),
      (_correlationId, _apiKey, _apiVersion, reader) => reader.readInt32(),
      false,
      false,
      (error, value) => {
        onComplete?.()
        if (error) reject(error)
        else resolve(value!)
      }
    )
  })
}

for (const enforceRequestTimeout of [undefined, true]) {
  test(`Connection times out unanswered requests with enforceRequestTimeout=${enforceRequestTimeout}`, { timeout: 3000 }, async t => {
    const { connection, broker } = createConnection(t, { enforceRequestTimeout })
    t.mock.timers.enable({ apis: ['setTimeout'] })
    await connection.connect('localhost', 9092)
    const received = once(broker, 'data')
    const timedOut = rejects(send(connection), TimeoutError)
    await received
    t.mock.timers.tick(50)
    await timedOut
  })
}

test('Connection accepts a late response when request timeouts are disabled', { timeout: 3000 }, async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const { connection, broker } = createConnection(t, { enforceRequestTimeout: false })
  await connection.connect('localhost', 9092)
  const received = once(broker, 'data')
  const result = send(connection)
  const [data] = await received
  t.mock.timers.tick(100)
  broker.write(Writer.create().appendInt32(data.readInt32BE(8)).appendInt32(42).prependLength().buffer)
  strictEqual(await result, 42)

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

async function queueReauthentication (t: TestContext, options: ConnectionOptions = { enforceRequestTimeout: false }) {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const { connection, broker } = createConnection(t, {
    maxInflights: 1,
    ...options,
    sasl: { mechanism: SASLMechanisms.PLAIN, username: 'test', password: 'test' }
  })
  const keys: number[] = []
  const errors: Error[] = []
  connection.on('error', error => errors.push(error))
  const received = Promise.withResolvers<number>()
  const handshake = Promise.withResolvers<Buffer>()
  let reauthenticating = false
  broker.on('data', (data: Buffer) => {
    const key = data.readInt16BE(4)
    const id = data.readInt32BE(8)
    keys.push(key)
    const reply = Writer.create().appendInt32(id)
    if (key === apiVersionsV3.api.key) {
      reply.appendInt16(0).appendInt8(1).appendInt32(0).appendTaggedFields()
    } else if (key === saslHandshakeV1.api.key) {
      reply.appendInt16(0).appendInt32(1).appendString('PLAIN', false)
      if (reauthenticating) {
        handshake.resolve(reply.prependLength().buffer)
        return
      }
    } else if (key === saslAuthenticateV2.api.key) {
      reply.appendInt8(0).appendInt16(0).appendString(null).appendBytes(Buffer.alloc(0)).appendInt64(0n).appendTaggedFields()
    } else {
      received.resolve(id)
      return
    }
    broker.write(reply.prependLength().buffer)
  })
  await connection.connect('localhost', 9092)
  keys.length = 0
  const completed = t.mock.fn()
  const result = send(connection, completed).catch((error: Error) => error)
  const id = await received.promise
  reauthenticating = true
  connection.reauthenticate()
  return { connection, broker, keys, errors, result, id, handshake: handshake.promise, completed }
}

test('SASL reauthentication times out behind a blocked request without a ready waiter', { timeout: 3000 }, async t => {
  const { connection, keys, errors, result, completed } = await queueReauthentication(t)
  t.mock.timers.tick(49)
  strictEqual(errors.length, 0)
  const closed = once(connection.socket, 'close')
  t.mock.timers.tick(1)
  strictEqual(connection.socket.destroyed, true)
  await closed
  ok(await result instanceof NetworkError)
  t.mock.timers.tick(100)
  strictEqual(completed.mock.callCount(), 1)
  strictEqual(errors.length, 1)
  ok(errors[0].cause instanceof AuthenticationError)
  ok(errors[0].cause.cause instanceof TimeoutError)
  deepStrictEqual(keys, [0])
})

test('SASL can use a slot released before the queue deadline', { timeout: 3000 }, async t => {
  const { connection, broker, keys, errors, result, id, handshake } = await queueReauthentication(t)
  const extended = once(connection, 'sasl:authentication:extended')
  t.mock.timers.tick(49)
  deepStrictEqual(keys, [0])
  broker.write(Writer.create().appendInt32(id).appendInt32(42).prependLength().buffer)
  strictEqual(await result, 42)
  const response = await handshake
  // The slot wait and response wait each get their own requestTimeout.
  t.mock.timers.tick(49)
  strictEqual(connection.socket.destroyed, false)
  broker.write(response)
  await extended
  t.mock.timers.tick(100)
  deepStrictEqual(keys, [0, saslHandshakeV1.api.key, saslAuthenticateV2.api.key])
  deepStrictEqual(errors, [])
  strictEqual(connection.isConnected(), true)
})

test('A stalled SASL handshake times out after admission to the queue', { timeout: 3000 }, async t => {
  const { connection, broker, keys, errors, result, id, handshake } = await queueReauthentication(t)
  t.mock.timers.tick(49)
  broker.write(Writer.create().appendInt32(id).appendInt32(42).prependLength().buffer)
  strictEqual(await result, 42)
  await handshake
  const closed = once(connection.socket, 'close')
  t.mock.timers.tick(50)
  await closed
  strictEqual(errors.length, 1)
  ok(errors[0].cause instanceof AuthenticationError)
  ok(errors[0].cause.cause instanceof TimeoutError)
  deepStrictEqual(keys, [0, saslHandshakeV1.api.key])
})

test('The default request deadline still applies while SASL waits', { timeout: 3000 }, async t => {
  const { connection, result, keys } = await queueReauthentication(t, {})
  const closed = once(connection.socket, 'close')
  t.mock.timers.tick(50)
  ok(await result instanceof TimeoutError)
  await closed
  deepStrictEqual(keys, [0])
})

for (const action of ['close', 'destroy']) {
  test(`Cancels the SASL queue deadline on ${action}`, { timeout: 3000 }, async t => {
    const { connection, keys, errors, result, completed } = await queueReauthentication(t)
    const closed = once(connection.socket, 'close')
    if (action === 'close') {
      await connection.close()
    } else {
      connection.socket.destroy()
    }
    await closed
    ok(await result instanceof NetworkError)
    const errorCount = errors.length
    t.mock.timers.tick(100)
    strictEqual(errors.length, errorCount)
    strictEqual(completed.mock.callCount(), 1)
    deepStrictEqual(keys, [0])
  })
}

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
