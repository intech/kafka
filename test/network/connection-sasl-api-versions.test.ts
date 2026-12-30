import { deepStrictEqual, ok, rejects, strictEqual } from 'node:assert'
import { once } from 'node:events'
import { type AddressInfo, createServer, type Socket } from 'node:net'
import test, { type TestContext } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { apiVersionsV1, apiVersionsV3, saslAuthenticateV2, saslHandshakeV1 } from '../../src/apis/index.ts'
import { clientSoftwareName, clientSoftwareVersion } from '../../src/clients/base/options.ts'
import { Connection, ConnectionStatuses, Reader, SASLMechanisms, TimeoutError, Writer } from '../../src/index.ts'

interface ReceivedRequest {
  apiKey: number
  apiVersion: number
  software?: [string, string]
}

const unsupportedVersion = 35

function createResponse (apiKey: number, apiVersion: number, supportsV3: boolean): Writer {
  const writer = Writer.create()

  if (apiKey === apiVersionsV3.api.key) {
    if (apiVersion === 3 && supportsV3) {
      return writer
        .appendInt16(0)
        .appendArray([[saslAuthenticateV2.api.key, 0, 2]], (w, [key, min, max]) => {
          w.appendInt16(key).appendInt16(min).appendInt16(max)
        })
        .appendInt32(0)
        .appendTaggedFields()
    }

    // Brokers answer an unsupported version with the v0 format, which has no throttle time
    writer.appendInt16(apiVersion === 3 ? unsupportedVersion : 0).appendArray(
      [[saslAuthenticateV2.api.key, 0, 0]],
      (w, [key, min, max]) => {
        w.appendInt16(key).appendInt16(min).appendInt16(max)
      },
      false,
      false
    )

    return apiVersion === 3 ? writer : writer.appendInt32(0)
  }

  if (apiKey === saslHandshakeV1.api.key) {
    return writer.appendInt16(0).appendArray(['PLAIN'], (w, mechanism) => w.appendString(mechanism, false), false, false)
  }

  // SaslAuthenticate: v2 is flexible, so it has tagged fields in the response header and in the body
  if (apiVersion === 2) {
    return writer.appendInt8(0).appendInt16(0).appendString(null).appendBytes(Buffer.alloc(0)).appendInt64(0n).appendTaggedFields()
  }

  return writer.appendInt16(0).appendString(null, false).appendBytes(Buffer.alloc(0), false)
}

async function startBroker (t: TestContext, supportsV3: boolean) {
  const requests: ReceivedRequest[] = []
  const sockets: Socket[] = []

  const server = createServer(socket => {
    let pending = Buffer.alloc(0)
    sockets.push(socket)

    socket.on('data', chunk => {
      const data = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
      pending = Buffer.concat([pending, data])

      while (pending.length >= 4 && pending.length >= 4 + pending.readInt32BE(0)) {
        const size = pending.readInt32BE(0)
        const reader = Reader.from(pending.subarray(4, 4 + size))
        pending = pending.subarray(4 + size)

        const apiKey = reader.readInt16()
        const apiVersion = reader.readInt16()
        const correlationId = reader.readInt32()
        reader.readNullableString(false)

        const request: ReceivedRequest = { apiKey, apiVersion }
        if (apiKey === apiVersionsV3.api.key && apiVersion === 3) {
          reader.readTaggedFields()
          request.software = [reader.readString(), reader.readString()]
        }
        requests.push(request)

        const payload = createResponse(apiKey, apiVersion, supportsV3)
        socket.write(Writer.create().appendInt32(correlationId).appendFrom(payload).prependLength().buffer)
      }
    })
  })

  t.after(async () => {
    for (const socket of sockets) {
      socket.destroy()
    }
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { port: (server.address() as AddressInfo).port, requests, sockets }
}

async function connectToBroker (t: TestContext, supportsV3: boolean): Promise<ReceivedRequest[]> {
  const { port, requests, sockets } = await startBroker(t, supportsV3)
  const connection = new Connection('test-client', {
    sasl: { mechanism: SASLMechanisms.PLAIN, username: 'admin', password: 'admin' }
  })
  t.after(() => connection.close())

  await connection.connect('127.0.0.1', port)
  deepStrictEqual(sockets.length, 1)

  return requests
}

test('Connection should identify the client with ApiVersions v3 before authenticating', async t => {
  deepStrictEqual(await connectToBroker(t, true), [
    { apiKey: apiVersionsV3.api.key, apiVersion: 3, software: [clientSoftwareName, clientSoftwareVersion] },
    { apiKey: saslHandshakeV1.api.key, apiVersion: 1 },
    { apiKey: saslAuthenticateV2.api.key, apiVersion: 2 }
  ])
})

test('Connection should downgrade to ApiVersions v1 on the same socket when the broker refuses v3', async t => {
  deepStrictEqual(await connectToBroker(t, false), [
    { apiKey: apiVersionsV3.api.key, apiVersion: 3, software: [clientSoftwareName, clientSoftwareVersion] },
    { apiKey: apiVersionsV1.api.key, apiVersion: 1 },
    { apiKey: saslHandshakeV1.api.key, apiVersion: 1 },
    { apiKey: saslAuthenticateV2.api.key, apiVersion: 0 }
  ])
})

async function pauseValidation (t: TestContext, authenticationTimeout?: number, reauthenticate = false) {
  const { port, sockets } = await startBroker(t, true)
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const validation = Promise.withResolvers<() => void>()
  const connection = new Connection('test-client', {
    connectTimeout: 5000,
    authenticationTimeout,
    sasl: {
      mechanism: SASLMechanisms.PLAIN,
      username: 'admin',
      password: 'admin',
      authBytesValidator (bytes, callback) {
        if (reauthenticate && connection.status === ConnectionStatuses.AUTHENTICATING) {
          callback(null, bytes)
        } else {
          validation.resolve(() => callback(null, bytes))
        }
      }
    }
  })
  t.after(() => connection.close())

  const initial = connection.connect('127.0.0.1', port) as Promise<void>
  if (reauthenticate) {
    await initial
    t.mock.timers.tick(20000)
    connection.reauthenticate()
  }
  const finish = await validation.promise
  const connecting = reauthenticate ? connection.ready() : initial
  return { connection, connecting, finish, port, sockets }
}

test('SASL should still use the connection deadline without an authentication timeout', async t => {
  const { connecting, port } = await pauseValidation(t)
  t.mock.timers.tick(5000)
  await rejects(connecting, { message: `Connection to 127.0.0.1:${port} timed out.` })
})

test('SASL should time out a stalled ApiVersions probe without retrying the handshake on a closed socket', async t => {
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const connection = new Connection('test-client', {
    authenticationTimeout: 100,
    sasl: { mechanism: SASLMechanisms.PLAIN, username: 'admin', password: 'admin' }
  })
  t.after(async () => {
    await connection.close()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const errors: Error[] = []
  connection.on('error', error => errors.push(error))
  const connecting = connection.connect('127.0.0.1', port) as Promise<void>
  const [socket] = await once(server, 'connection')
  await once(socket, 'data')
  const closed = new Promise<void>(resolve => connection.once('close', resolve))
  t.mock.timers.tick(100)
  await rejects(connecting, TimeoutError)
  await closed
  strictEqual(errors.length, 1)
  strictEqual(connection.status, ConnectionStatuses.CLOSED)
})

test('SASL should have its own budget after connecting and cancel its timer on success', async t => {
  const { connection, connecting, finish, port, sockets } = await pauseValidation(t, 10000)
  const waiting = connection.connect('127.0.0.1', port)
  t.mock.timers.tick(9999)
  strictEqual(connection.status, ConnectionStatuses.AUTHENTICATING)
  finish()
  await Promise.all([connecting, waiting])
  t.mock.timers.tick(10000)
  strictEqual(connection.isConnected(), true)
  strictEqual(sockets.length, 1)
})

test('A provider from a closed SASL attempt should never send credentials on a new socket', async t => {
  const { port } = await startBroker(t, true)
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const started = Promise.withResolvers<void>()
  const credential = Promise.withResolvers<string>()
  const connection = new Connection('test-client', {
    authenticationTimeout: 100,
    sasl: {
      mechanism: SASLMechanisms.PLAIN,
      username: 'admin',
      password () {
        started.resolve()
        return credential.promise
      }
    }
  })
  t.after(() => connection.close())
  const first = connection.connect('127.0.0.1', port) as Promise<void>
  await started.promise
  const rejected = rejects(first, { message: 'Connection closed while waiting for ready.' })
  const closing = connection.close()
  t.mock.timers.tick(100)
  await Promise.all([closing, rejected])

  const send = t.mock.method(connection, 'send')
  const handshake = once(connection, 'sasl:handshake')
  const second = connection.connect('127.0.0.1', port)
  await handshake
  credential.resolve('admin')
  await second
  await setImmediate()
  const requests = send.mock.calls.filter(call => call.arguments[0] === saslAuthenticateV2.api.key)
  strictEqual(requests.length, 1)
})

for (const reauthenticate of [false, true]) {
  const phase = reauthenticate ? 'reauthentication' : 'authentication'
  test(`SASL ${phase} should fail every waiter once and ignore late validation`, async t => {
    const { connection, connecting, finish, port } = await pauseValidation(t, 10000, reauthenticate)
    const timeouts: TimeoutError[] = []
    connection.on('timeout', error => timeouts.push(error))
    t.mock.timers.tick(6000)
    const second = connection.ready()
    t.mock.timers.tick(4000)
    strictEqual(timeouts.length, 1)
    const error = timeouts[0]
    ok(error instanceof TimeoutError)
    strictEqual(error.canRetry, true)
    deepStrictEqual(error.broker, { host: '127.0.0.1', port })
    strictEqual(error.message, `SASL authentication to 127.0.0.1:${port} timed out after 10000ms.`)
    for (const waiter of [connecting, second]) await rejects(waiter, reason => reason === error)
    finish()
    strictEqual(connection.isConnected(), false)
    strictEqual(connection.socket.destroyed, true)
    t.mock.timers.tick(10000)
    strictEqual(timeouts.length, 1)
  })
}
