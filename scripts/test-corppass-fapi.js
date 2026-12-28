#!/usr/bin/env node
/**
 * End-to-end smoke test for the CorpPass FAPI 2.0 flow.
 *
 * Prerequisites: MockPass running on PORT (default 5156).
 *
 *   PORT=5156 node index.js   (in one terminal)
 *   node scripts/test-corppass-fapi.js   (in another)
 *
 * Exercises: PAR -> auth (custom profile) -> token -> userinfo.
 * Verifies the userinfo response carries an auth_info payload shaped per
 * CorpPass spec (Result_Set -> ESrvc_Result -> Auth_Result_Set -> Row).
 */
const crypto = require('crypto')
const jose = require('jose')
const fs = require('fs')
const path = require('path')

const BASE = process.env.MOCKPASS_BASE || 'http://localhost:5156'
const IDP_BASE = `${BASE}/corppass/v3/fapi`
const REDIRECT_URI = 'http://localhost:3001/callback'
const CLIENT_ID = 'mock-fapi-client-id'

// Sample profile (matches an entry in lib/assertions.js → oidc.corpPass)
const TEST_PROFILE = {
  nric: 'S8979373D',
  uuid: 'a9865837-7bd7-46ac-bef4-42a76a946424',
  uen: '123456789A',
}

const FAPI_RP_PRIVATE_JWKS = path.resolve(
  __dirname,
  '../static/certs/fapi-rp-private.json',
)
const FAPI_ASP_PUBLIC_JWKS = path.resolve(
  __dirname,
  '../static/certs/fapi-asp-public.json',
)

function generatePkce() {
  const code_verifier = crypto.randomBytes(48).toString('base64url')
  const code_challenge = crypto
    .createHash('sha256')
    .update(code_verifier)
    .digest('base64url')
  return { code_verifier, code_challenge }
}

function randString(len) {
  return crypto.randomBytes(len).toString('base64url').slice(0, len)
}

async function getTestTokens(
  endpoint,
  ephemeralPrivateKey,
  accessToken,
  method = 'POST',
) {
  const body = { endpoint, method }
  if (ephemeralPrivateKey) body.ephemeralPrivateKey = ephemeralPrivateKey
  if (accessToken) body.access_token = accessToken
  const res = await fetch(`${IDP_BASE}/tests/generate-tokens`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw new Error(`generate-tokens failed: ${await res.text()}`)
  return await res.json()
}

async function decryptPayload(encrypted, enc) {
  const rpJwks = JSON.parse(fs.readFileSync(FAPI_RP_PRIVATE_JWKS, 'utf8'))
  const rpEncKey = rpJwks.keys.find((k) => k.use === 'enc')
  const key = await jose.importJWK(rpEncKey, rpEncKey.alg)
  const { plaintext } = await jose.compactDecrypt(encrypted, key, {
    contentEncryptionAlgorithms: [enc]
  })
  // plaintext is a JWS — extract claims
  const jws = new TextDecoder().decode(plaintext)
  const aspJwks = JSON.parse(fs.readFileSync(FAPI_ASP_PUBLIC_JWKS, 'utf8'))
  const aspKeyset = jose.createLocalJWKSet(aspJwks)
  const { payload } = await jose.jwtVerify(jws, aspKeyset)
  return payload
}

async function executeFapiFlow(
  scope,
  {
    extraProfileParams = {},
    personaLabel = null,
    expectedProfile = TEST_PROFILE,
  } = {},
) {
  const { code_verifier, code_challenge } = generatePkce()
  const state = randString(40)
  const nonce = randString(40)

  // 1. PAR
  console.log(`1. POST /par (scope: "${scope}") ...`)
  const parTokens = await getTestTokens(`${IDP_BASE}/par`)
  const parBody = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope,
    state,
    nonce,
    code_challenge,
    code_challenge_method: 'S256',
    client_assertion_type:
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: parTokens.clientAssertionToken,
  })
  const parRes = await fetch(`${IDP_BASE}/par`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      DPoP: parTokens.dpopToken,
    },
    body: parBody,
  })
  if (!parRes.ok) {
    throw new Error(`PAR failed [${parRes.status}]: ${await parRes.text()}`)
  }
  const { request_uri } = await parRes.json()
  console.log(`   ✓ request_uri obtained: ${request_uri.slice(0, 60)}...`)

  // 2. Auth (either select seeded persona from /auth UI or use /auth/custom-profile)
  let code
  if (personaLabel) {
    console.log(`2. GET /auth (select seeded persona "${personaLabel}") ...`)
    const authUrl = new URL(`${IDP_BASE}/auth`)
    authUrl.searchParams.set('client_id', CLIENT_ID)
    authUrl.searchParams.set('request_uri', request_uri)
    const authRes = await fetch(authUrl.toString())
    if (!authRes.ok) {
      throw new Error(
        `Auth UI failed [${authRes.status}]: ${await authRes.text()}`,
      )
    }
    const HTML_ENTITIES = {
      '&amp;': '&',
      '&#x2f;': '/',
      '&#x3d;': '=',
    }
    const decodedHtml = (await authRes.text()).replace(
      /&(?:amp|#x2f|#x3d);/gi,
      (entity) => HTML_ENTITIES[entity.toLowerCase()],
    )
    const escapedLabel = personaLabel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const match = decodedHtml.match(
      new RegExp(`data-asserturl="([^"]+)"[^>]*>\\s*${escapedLabel}\\s*<`, 'i'),
    )
    if (!match) {
      throw new Error(`Persona "${personaLabel}" not found in /auth login page`)
    }
    code = new URL(match[1]).searchParams.get('code')
  } else {
    console.log('2. GET /auth/custom-profile (skip UI) ...')
    const authUrl = new URL(`${IDP_BASE}/auth/custom-profile`)
    authUrl.searchParams.set('request_uri', request_uri)
    authUrl.searchParams.set('nric', expectedProfile.nric)
    authUrl.searchParams.set('uuid', expectedProfile.uuid)
    authUrl.searchParams.set('uen', expectedProfile.uen)
    for (const [k, v] of Object.entries(extraProfileParams)) {
      authUrl.searchParams.set(k, v)
    }
    const authRes = await fetch(authUrl.toString(), { redirect: 'manual' })
    if (authRes.status !== 302) {
      throw new Error(
        `Auth failed [${authRes.status}]: ${await authRes.text()}`,
      )
    }
    const location = authRes.headers.get('location')
    code = new URL(location).searchParams.get('code')
  }
  if (!code) throw new Error('No auth code obtained from auth step')
  console.log(`   ✓ auth code obtained: ${code.slice(0, 30)}...`)

  // 3. Token exchange
  console.log('3. POST /token ...')
  const tokenTokens = await getTestTokens(
    `${IDP_BASE}/token`,
    parTokens.ephemeralPrivateKey,
  )
  const tokenBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier,
    client_assertion_type:
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: tokenTokens.clientAssertionToken,
  })
  const tokenRes = await fetch(`${IDP_BASE}/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      DPoP: tokenTokens.dpopToken,
    },
    body: tokenBody,
  })
  if (!tokenRes.ok) {
    throw new Error(
      `Token failed [${tokenRes.status}]: ${await tokenRes.text()}`,
    )
  }
  const { access_token, id_token, token_type } = await tokenRes.json()
  console.log(`   ✓ token_type: ${token_type}`)
  console.log(`   ✓ access_token: ${access_token.slice(0, 30)}...`)
  console.log(`   ✓ id_token: ${id_token.slice(0, 30)}... (encrypted JWE)`)

  // 4. Decrypt id_token, check shape per new FAPI 2.0 CorpPass spec
  console.log('4. Decrypt id_token ...')
  const idClaims = await decryptPayload(id_token, 'A256CBC-HS512')
  console.log(`   ✓ sub: ${idClaims.sub}`)
  console.log(`   ✓ aud: ${idClaims.aud}`)
  console.log(`   ✓ iss: ${idClaims.iss}`)
  console.log(`   ✓ sub_type: ${idClaims.sub_type}`)

  if (idClaims.sub !== expectedProfile.uen) {
    throw new Error(
      `id_token sub should be entity UEN (${expectedProfile.uen}), got: ${idClaims.sub}`,
    )
  }
  if (idClaims.sub_type !== 'entity') {
    throw new Error(
      `id_token sub_type should be 'entity', got: ${idClaims.sub_type}`,
    )
  }
  if (
    !idClaims.sub_attributes ||
    idClaims.sub_attributes.entity_reg_number !== expectedProfile.uen ||
    idClaims.sub_attributes.entity_type !== 'UEN'
  ) {
    throw new Error(
      `id_token missing or invalid sub_attributes for UEN ${expectedProfile.uen}`,
    )
  }
  if (!idClaims.act || idClaims.act.sub !== expectedProfile.uuid) {
    throw new Error(
      `id_token act claim missing or has invalid sub, expected ${expectedProfile.uuid}`,
    )
  }
  if (idClaims.act.sub_attributes?.identity_number !== expectedProfile.nric) {
    throw new Error(
      `id_token act.sub_attributes missing or has invalid identity_number, expected ${expectedProfile.nric}`,
    )
  }
  if (idClaims.EntityInfo) {
    throw new Error(
      'id_token unexpectedly contains legacy EntityInfo claim — CorpPass FAPI 2.0 should only use new spec',
    )
  }

  // 5. Userinfo
  console.log('5. GET /userinfo ...')
  const userinfoTokens = await getTestTokens(
    `${IDP_BASE}/userinfo`,
    parTokens.ephemeralPrivateKey,
    access_token,
    'GET',
  )
  const userinfoRes = await fetch(`${IDP_BASE}/userinfo`, {
    headers: {
      Authorization: `DPoP ${access_token}`,
      DPoP: userinfoTokens.dpopToken,
    },
  })
  if (!userinfoRes.ok) {
    throw new Error(
      `Userinfo failed [${userinfoRes.status}]: ${await userinfoRes.text()}`,
    )
  }
  const userinfoEncrypted = await userinfoRes.text()
  console.log(`   ✓ JWE received: ${userinfoEncrypted.slice(0, 30)}...`)

  // 6. Decrypt and verify userinfo JWE/JWS
  console.log('6. Decrypt userinfo JWE & verify JWS ...')
  const userinfoClaims = await decryptPayload(userinfoEncrypted, 'A256GCM')
  console.log(`   ✓ sub: ${userinfoClaims.sub}`)
  if (userinfoClaims.sub !== expectedProfile.uen) {
    throw new Error(
      `userinfo sub must match id_token sub (${expectedProfile.uen}), got: ${userinfoClaims.sub}`,
    )
  }

  return { idClaims, userinfoClaims }
}

;(async () => {
  console.log(`\n=== CorpPass FAPI 2.0 e2e test ===`)
  console.log(`Target: ${IDP_BASE}\n`)

  // Scenario A: CorpPass Login (auth_info)
  console.log('--- Scenario A: CorpPass Login (openid authinfo) ---')
  const { userinfoClaims: loginInfo } = await executeFapiFlow('openid authinfo')
  if (!loginInfo.auth_info) {
    throw new Error('userinfo missing auth_info claim')
  }
  const authInfo = JSON.parse(loginInfo.auth_info)
  const row = authInfo.Result_Set?.ESrvc_Result?.[0]?.Auth_Result_Set?.Row?.[0]
  if (!row) throw new Error('auth_info malformed: no Row[0]')
  console.log(
    `   ✓ CPESrvcID:    ${authInfo.Result_Set.ESrvc_Result[0].CPESrvcID}`,
  )
  console.log(`   ✓ CPEntID_SUB:  ${row.CPEntID_SUB}`)
  console.log(`   ✓ CPRole:       ${row.CPRole}`)
  console.log(`   ✓ Validity:     ${row.StartDate} → ${row.EndDate}`)

  // Scenario B: MyInfo Business v3 using seeded persona from static/myinfo/business.json
  console.log(
    '\n--- Scenario B: MyInfo Business v3 (seeded persona in static/myinfo/business.json) ---',
  )
  const seededPersona = {
    nric: 'S9812379B',
    uuid: '952b0342-0649-a6fe-245b-87cfcc3d38da',
    uen: '123456789A',
  }
  const { userinfoClaims: seededBiz } = await executeFapiFlow(
    'openid entity.basic_profile.name entity.address user.identity corppass.email',
    {
      personaLabel: 'S9812379B / UEN: 123456789A [MyInfo Business]',
      expectedProfile: seededPersona,
    },
  )
  if (
    seededBiz.entity_info?.basic_profile?.name?.value !==
    'ACME SINGAPORE PTE. LTD.'
  ) {
    throw new Error(
      'userinfo missing or mismatched seeded entity_info.basic_profile.name',
    )
  }
  if (seededBiz.entity_info?.address?.postal?.value !== '117438') {
    throw new Error('userinfo missing or mismatched seeded entity_info.address')
  }
  if (
    seededBiz.person_info?.uinfin?.value !== 'S9812379B' ||
    seededBiz.person_info?.name?.value !== 'LIM YONG XIANG'
  ) {
    throw new Error('userinfo missing or mismatched seeded person_info')
  }
  if (
    seededBiz.corppass_info?.email?.value !==
    'yongxiang.lim@acmesingapore.example.sg'
  ) {
    throw new Error('userinfo missing or mismatched seeded corppass_info.email')
  }
  console.log(
    `   ✓ entity_info.basic_profile.name: ${seededBiz.entity_info.basic_profile.name.value}`,
  )
  console.log(
    `   ✓ entity_info.address.postal:     ${seededBiz.entity_info.address.postal.value}`,
  )
  console.log(
    `   ✓ person_info.uinfin / name:      ${seededBiz.person_info.uinfin.value} / ${seededBiz.person_info.name.value}`,
  )
  console.log(
    `   ✓ corppass_info.email:            ${seededBiz.corppass_info.email.value}`,
  )

  // Scenario C: MyInfo Business v3 using custom profile overrides
  console.log(
    '\n--- Scenario C: MyInfo Business v3 (/auth/custom-profile overrides) ---',
  )
  const { userinfoClaims: customBiz } = await executeFapiFlow(
    'openid entity.basic_profile.name entity.address user.identity corppass.email',
    {
      extraProfileParams: {
        entity_name: 'CUSTOM TEST PTE LTD',
        name: 'JANE DOE',
        email: 'jane@custom.example.com',
      },
    },
  )
  if (
    customBiz.entity_info?.basic_profile?.name?.value !== 'CUSTOM TEST PTE LTD'
  ) {
    throw new Error('custom entity_info.basic_profile.name mismatch')
  }
  if (!customBiz.entity_info?.address?.unavailable) {
    throw new Error('expected unseeded custom entity address to be unavailable')
  }
  if (
    customBiz.person_info?.uinfin?.value !== TEST_PROFILE.nric ||
    customBiz.person_info?.name?.value !== 'JANE DOE'
  ) {
    throw new Error('custom person_info mismatch')
  }
  if (customBiz.corppass_info?.email?.value !== 'jane@custom.example.com') {
    throw new Error('custom corppass_info.email mismatch')
  }
  console.log(
    `   ✓ custom entity_info.name:        ${customBiz.entity_info.basic_profile.name.value}`,
  )
  console.log(`   ✓ custom entity_info.address:     unavailable (as expected)`)
  console.log(
    `   ✓ custom person_info.name:        ${customBiz.person_info.name.value}`,
  )
  console.log(
    `   ✓ custom corppass_info.email:     ${customBiz.corppass_info.email.value}`,
  )

  console.log('\n=== ALL CHECKS PASSED ===\n')
})().catch((e) => {
  console.error('\n!!! TEST FAILED !!!')
  console.error(e.stack || e.message || e)
  process.exit(1)
})
