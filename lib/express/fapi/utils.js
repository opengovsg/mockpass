const {
  createHash,
  generateKeyPairSync,
  createPrivateKey,
  createPublicKey,
  randomUUID,
} = require('crypto')
const assert = require('assert')
const jose = require('jose')
const { readFileSync } = require('fs')
const path = require('path')
const assertions = require('../../assertions')

const MyInfoPersonScopes = assertions.myinfo.v3.attributes.basic
const MyInfoBusinessEntityScopes = assertions.myinfo.business.attributes.entity
const MyInfoBusinessCorpPassScopes =
  assertions.myinfo.business.attributes.corppass
const SupportedScopes = ['openid', 'user.identity', ...MyInfoPersonScopes]
const CorpPassSupportedScopes = [
  'openid',
  'user.identity',
  'entity.identity',
  'authinfo',
  ...MyInfoBusinessEntityScopes.map((s) => `entity.${s}`),
  ...MyInfoBusinessCorpPassScopes.map((s) => `corppass.${s}`),
]

const SupportedClaims = {
  NONCE: 'nonce',
  AUDIENCE: 'aud',
  ISS: 'iss',
  SUB: 'sub',
  EXP: 'exp',
  IAT: 'iat',
}
const SupportedGrantTypes = {
  AUTHORIZATION_CODE: 'authorization_code',
}

const SupportedResponseTypes = {
  CODE: 'code',
}

const AllowedAcrValues = [
  'urn:singpass:authentication:loa:1',
  'urn:singpass:authentication:loa:2',
  'urn:singpass:authentication:loa:3',
]
const AllowedAuthenticationContextTypes = ['APP_AUTHENTICATION_DEFAULT']
const AllowedHttpsRedirectTypes = ['app_claimed_https', 'standard_https']
const clientAssertionConfig = {
  CLOCK_SKEW: 60, // 1 minute
  MAX_AGE: 120, //2 minutes
}
const dpopConfiguration = {
  MAX_AGE: 120,
  ALLOWED_DPOP_HEADER_TYP: ['dpop+jwt'],
  ALLOWED_DPOP_HEADER_ALG: ['ES256'],
  DPOP_CLOCK_SKEW: 60,
}

const idTokenConfiguration = {
  TOKEN_EXPIRY: 1800,
}

const FAPI_SUFFIX_PATH = '/v3/fapi'
const FAPI_ASP_SIGNING_KID = 'fapi-asp-sig-key-01'
const FAPI_ASP_ENCRYPTION_KID = 'fapi-asp-enc-key-01'
const FAPI_ASP_PRIVATE_JWKS_PATH = '../../../static/certs/fapi-asp-private.json'
const FAPI_ASP_PUBLIC_JWKS_PATH = '../../../static/certs/fapi-asp-public.json'
const FAPI_RP_PRIVATE_JWKS_PATH = '../../../static/certs/fapi-rp-private.json'
const FAPI_RP_PUBLIC_JWKS_PATH = '../../../static/certs/fapi-rp-public.json'
const fapiClientConfiguration = {
  //This is only used for the /generate-tokens call. If used, your POST request must also use the same client_id
  client_id: 'mock-fapi-client-id',

  //If populated, mockpass will fetch from this endpoint. Ensure that enc key and sig key are included
  client_jwks: process.env.FAPI_CLIENT_JWKS_ENDPOINT || null,
}

function getFapiPath(idp) {
  assert(idp, 'IDP is required')
  return `/${String(idp).toLowerCase()}${FAPI_SUFFIX_PATH}`
}

function inferIdpFromRequest(req) {
  const [, idp] = req.path.split('/')
  assert(idp, 'Unable to infer IDP from request path')
  return idp
}

function getIssuerFromRequest(req) {
  return `${req.protocol}://${req.get('host')}${getFapiPath(
    inferIdpFromRequest(req),
  )}`
}

function getFapiOpenIdConfiguration(req, idp) {
  const issuer = getIssuerFromRequest(req)
  const isCorpPass =
    (idp || inferIdpFromRequest(req)).toLowerCase() === 'corppass'

  return {
    issuer,
    pushed_authorization_request_endpoint: `${issuer}/par`,
    authorization_endpoint: `${issuer}/auth`,
    jwks_uri: `${issuer}/.well-known/keys`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    response_types_supported: Object.values(SupportedResponseTypes),
    scopes_supported: isCorpPass ? CorpPassSupportedScopes : SupportedScopes,
    subject_types_supported: ['public'],
    claims_supported: isCorpPass
      ? [
          ...Object.values(SupportedClaims),
          'auth_info',
          'entity_info',
          'person_info',
          'corppass_info',
          'sub_attributes',
          'act',
          'sub_type',
        ]
      : Object.values(SupportedClaims),
    grant_types_supported: Object.values(SupportedGrantTypes),
    token_endpoint_auth_methods_supported: ['private_key_jwt'],
    token_endpoint_auth_signing_alg_values_supported: ['ES256'],
    id_token_signing_alg_values_supported: ['ES256'],
    id_token_encryption_alg_values_supported: [
      'ECDH-ES+A256KW',
      'ECDH-ES+A192KW',
      'ECDH-ES+A128KW',
    ],
    id_token_encryption_enc_values_supported: ['A256CBC-HS512'],
    userinfo_signing_alg_values_supported: ['ES256'],
    userinfo_encryption_alg_values_supported: [
      'ECDH-ES+A256KW',
      'ECDH-ES+A192KW',
      'ECDH-ES+A128KW',
    ],
    userinfo_encryption_enc_values_supported: ['A256GCM'],
  }
}

/**
 * Helper function to generate a DPoP, client assertion token, and return the ephemeral private key.
 */
async function generateDpopAndClientAssertionToken(req) {
  const { publicKey, privateKey } = generateKeys(req.body.ephemeralPrivateKey)
  const dpopToken = await generateDpopToken(req, publicKey, privateKey)
  const clientAssertionToken = await generateClientAssertionToken(req)
  return {
    ephemeralPrivateKey: privateKey,
    dpopToken,
    clientAssertionToken,
  }
}
function generateKeys(ephemeralPrivateKey) {
  let publicKey, privateKey
  if (ephemeralPrivateKey) {
    //For later part of the FAPI flow, as the ephemeral private key needs to be reused.
    privateKey = ephemeralPrivateKey
    if (typeof privateKey === 'string') {
      privateKey = privateKey.replace(/\\n/g, '\n')
    }
    const keyObject = createPrivateKey({
      key: privateKey,
      format: 'pem',
    })
    publicKey = createPublicKey(keyObject).export({ format: 'jwk' })
  } else {
    //Generate a new key if no private key is provided.
    const keyPair = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
      publicKeyEncoding: { format: 'jwk' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    })
    publicKey = keyPair.publicKey
    privateKey = keyPair.privateKey
  }
  return { publicKey, privateKey }
}
function hashAccessToken(accessToken) {
  return createHash('sha256').update(accessToken).digest('base64url')
}

async function generateDpopToken(req, publicKey, privateKey) {
  const { access_token: accessToken, method = 'POST' } = req.body
  const dpop = {
    max_age: dpopConfiguration.MAX_AGE,
    header: {
      alg: 'ES256',
      typ: 'dpop+jwt',
      jwk: {
        kty: publicKey.kty,
        crv: publicKey.crv,
        x: publicKey.x,
        y: publicKey.y,
      },
    },
    body: {
      htu: req.body.endpoint,
      htm: method.toUpperCase(),
      jti: randomUUID(),
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + dpopConfiguration.MAX_AGE,
      nonce: randomUUID(),
      ...(accessToken ? { ath: hashAccessToken(accessToken) } : {}),
    },
  }
  const dpopKey = createPrivateKey({
    key: privateKey,
    format: 'pem',
    type: 'pkcs8',
  })
  return await new jose.SignJWT(dpop.body)
    .setProtectedHeader(dpop.header)
    .sign(dpopKey)
}
async function generateClientAssertionToken(req) {
  const clientAssertionPrivateKey = JSON.parse(
    readFileSync(path.resolve(__dirname, FAPI_RP_PRIVATE_JWKS_PATH)),
  )['keys'].find((key) => key.use === 'sig')
  if (!clientAssertionPrivateKey)
    throw new Error('No RP signing private key found')
  const clientAssertionPublicKey = JSON.parse(
    readFileSync(path.resolve(__dirname, FAPI_RP_PUBLIC_JWKS_PATH)),
  )['keys'].find((key) => key.use === 'sig')
  if (!clientAssertionPublicKey)
    throw new Error('No RP signing public key found')
  const clientAssertion = {
    headers: {
      alg: 'ES256',
      kid: clientAssertionPublicKey.kid,
      typ: 'JWT',
    },
    payload: {
      iss: fapiClientConfiguration.client_id,
      sub: fapiClientConfiguration.client_id,
      aud: getFapiOpenIdConfiguration(req).issuer,
      jti: randomUUID(),
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 120,
    },
  }

  const clientKey = await jose.importJWK(clientAssertionPrivateKey, 'ES256')
  return await new jose.SignJWT(clientAssertion.payload)
    .setProtectedHeader(clientAssertion.headers)
    .sign(clientKey)
}

module.exports = {
  AllowedAcrValues,
  AllowedAuthenticationContextTypes,
  AllowedHttpsRedirectTypes,
  clientAssertionConfig,
  CorpPassSupportedScopes,
  dpopConfiguration,
  FAPI_ASP_ENCRYPTION_KID,
  FAPI_ASP_PRIVATE_JWKS_PATH,
  FAPI_ASP_PUBLIC_JWKS_PATH,
  FAPI_ASP_SIGNING_KID,
  FAPI_RP_PRIVATE_JWKS_PATH,
  FAPI_RP_PUBLIC_JWKS_PATH,
  getFapiPath,
  fapiClientConfiguration,
  generateDpopAndClientAssertionToken,
  getFapiOpenIdConfiguration,
  hashAccessToken,
  idTokenConfiguration,
  MyInfoBusinessCorpPassScopes,
  MyInfoBusinessEntityScopes,
  MyInfoPersonScopes,
  SupportedGrantTypes,
  SupportedResponseTypes,
  SupportedScopes,
}
