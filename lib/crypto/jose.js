const crypto = require('crypto')
const jose = require('jose')

const toPublicJwk = async (pem) => {
  const { kty, ...params } = crypto
    .createPublicKey(pem)
    .export({ format: 'jwk' })
  const kid = await jose.calculateJwkThumbprint({ kty, ...params })
  return { kty, kid, ...params }
}

// Certificates are identified by their common name where there is one
const getKeyId = async (pem) => {
  if (pem.toString().includes('-----BEGIN CERTIFICATE-----')) {
    const { subject } = new crypto.X509Certificate(pem).toLegacyObject()
    if (subject?.CN) {
      return subject.CN
    }
  }
  return (await toPublicJwk(pem)).kid
}

const signJws = async (payload, privateKeyPem) =>
  new jose.CompactSign(Buffer.from(payload))
    .setProtectedHeader({ alg: 'RS256', kid: await getKeyId(privateKeyPem) })
    .sign(crypto.createPrivateKey(privateKeyPem))

const encryptJwe = async (plaintext, publicKeyPem, header = {}) => {
  const publicKey = crypto.createPublicKey(publicKeyPem)
  return new jose.CompactEncrypt(Buffer.from(plaintext))
    .setProtectedHeader({
      ...header,
      enc: 'A128CBC-HS256',
      alg: publicKey.asymmetricKeyType === 'ec' ? 'ECDH-ES' : 'RSA-OAEP',
      kid: await getKeyId(publicKeyPem),
    })
    .encrypt(publicKey)
}

const createPayloadJwk = async () => {
  const k = crypto.randomBytes(32).toString('base64url')
  const kid = await jose.calculateJwkThumbprint({ kty: 'oct', k })
  return { kty: 'oct', kid, alg: 'A256GCM', k }
}

const encryptWithPayloadJwk = (plaintext, { k, kid }) =>
  new jose.CompactEncrypt(Buffer.from(plaintext))
    .setProtectedHeader({ enc: 'A256GCM', alg: 'dir', kid })
    .encrypt(Buffer.from(k, 'base64url'))

module.exports = {
  createPayloadJwk,
  encryptJwe,
  encryptWithPayloadJwk,
  signJws,
  toPublicJwk,
}
