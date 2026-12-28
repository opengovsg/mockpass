const assert = require('assert')
const crypto = require('crypto')
const FapiUtils = require('./utils.js')
const { readFileSync } = require('fs')
const path = require('path')
const jose = require('jose')
const {
  FAPI_ACCESS_TOKEN_EXPIRY_SECONDS,
  generateAccessTokenForFapi,
  generateAuthCodeForFapi,
  lookUpByAccessToken,
  lookUpByAuthCode,
} = require('../../auth-code')
const {
  invalidDpopProof,
  invalidRequest,
  invalidToken,
} = require('./userinfo-error')
const fs = require('fs')
const { buildAssertURL, idGenerator } = require('../oidc/utils')
const { render } = require('mustache')
const ExpiryMap = require('expiry-map')

const makeClaim = (value) => ({
  lastupdated: '2023-03-23',
  source: '1',
  classification: 'C',
  value,
})

const makeUnavailableClaim = () => ({
  lastupdated: '',
  source: '',
  classification: '',
  unavailable: true,
})

class FapiService {
  constructor(idp = 'singPass') {
    this.idp = idp
    this.map = new ExpiryMap(5 * 60 * 1000) // PAR request expires in 5 minutes
  }

  async handleParRequest(req) {
    verifyParRequestBody(req, this.idp)
    const parEndpoint = FapiUtils.getFapiOpenIdConfiguration(
      req,
      this.idp,
    ).pushed_authorization_request_endpoint
    const [, dpopJkt] = await Promise.all([
      verifyClientAssertion(req),
      verifyDpop(
        req.headers['dpop'],
        // clients can pass either the DPoP header, or POST body dpop_jkt
        req.body['dpop_jkt'] ?? null,
        parEndpoint,
      ),
    ])

    const request_uri = `urn:ietf:params:oauth:request_uri:${crypto
      .randomBytes(64)
      .toString('base64url')}`

    const object = {
      request_uri,
      redirect_uri: req.body.redirect_uri,
      client_id: req.body.client_id,
      code_challenge: req.body.code_challenge,
      code_challenge_method: req.body.code_challenge_method,
      scope: req.body.scope,
      nonce: req.body.nonce,
      state: req.body.state,
      dpopJkt,
    }

    this.map.set(request_uri, object)

    return request_uri
  }

  async handleAuthorizationRequest(req) {
    const authRequest = this.map.get(req.query.request_uri)
    if (!authRequest) throw new Error('No PAR request found in session')
    verifyAuthRequestBody(req, authRequest)
    return authRequest
  }

  async handleTokenRequest(req) {
    const authCodeSession = lookUpByAuthCode(req.body.code, {
      isStateless: false,
    })
    if (!authCodeSession) throw new Error('No auth request found in session')
    const { authRequest, profile } = authCodeSession
    if (!profile) throw new Error('No profile found in session')
    verifyTokenRequestBody(req, authRequest)
    const tokenEndpoint = FapiUtils.getFapiOpenIdConfiguration(
      req,
      this.idp,
    ).token_endpoint
    await verifyClientAssertion(req)
    const dpopJkt = await verifyDpop(
      req.headers['dpop'],
      authRequest.dpopJkt,
      tokenEndpoint,
    )
    return this.generateTokenResponse(req, { profile, authRequest, dpopJkt })
  }

  handleCustomProfileAuthorizationRequest(req) {
    const {
      nric,
      uuid,
      uen,
      sub_uen: subUen,
      cp_role: cpRole,
      entity_name: entityName,
      name,
      email,
      request_uri,
    } = req.query
    assert(request_uri, 'Request URI is required')
    assert(nric, 'NRIC is required')
    assert(uuid, 'UUID is required')

    const authRequest = this.map.get(request_uri)
    if (!authRequest) throw new Error('No PAR request found in session')

    const profile = { nric, uuid }
    if (this.idp === 'corpPass') {
      profile.uen = uen
      if (subUen) profile.subUen = subUen
      if (cpRole) profile.cpRole = cpRole
      if (entityName) profile.entity_name = entityName
      if (name) profile.name = name
      if (email) profile.email = email
    }
    const authCode = generateAuthCodeForFapi({ profile, authRequest })
    return buildAssertURL(authRequest.redirect_uri, authCode, authRequest.state)
  }

  generateLoginPage(profiles, idp, authRequest) {
    const state = authRequest.state
    const values = profiles.map((profile) => {
      const authCode = generateAuthCodeForFapi({ profile, authRequest })
      const assertURL = buildAssertURL(
        authRequest.redirect_uri,
        authCode,
        state,
      )
      const id = idGenerator[idp](profile)
      return { id, assertURL }
    })
    const LOGIN_TEMPLATE = fs.readFileSync(
      path.resolve(__dirname, '../../../static/html/login-page.html'),
      'utf8',
    )
    // console.debug('values: ', values) //useful when you want to test without a RP system
    return render(LOGIN_TEMPLATE, {
      values,
      customProfileConfig: {
        endpoint: `${FapiUtils.getFapiPath(
          idp.toLowerCase(),
        )}/auth/custom-profile`,
        showUuid: true,
        showUen: idp === 'corpPass',
        requestUri: authRequest.request_uri,
        redirectURI: authRequest.redirect_uri,
        state: authRequest.state,
        nonce: authRequest.nonce,
      },
    })
  }

  async generateTokenResponse(req, { profile, authRequest, dpopJkt }) {
    const expires_in = FapiUtils.idTokenConfiguration.TOKEN_EXPIRY //30 minutes
    const baseClaims = {
      aud: authRequest.client_id,
      acr: 'urn:singpass:authentication:loa:1', //Mockpass only
      amr: ['pwd'],
      iss: FapiUtils.getFapiOpenIdConfiguration(req, this.idp).issuer,
      exp: Math.floor(Date.now() / 1000) + expires_in,
      iat: Math.floor(Date.now() / 1000),
      nonce: authRequest.nonce,
    }

    const id_token =
      this.idp === 'corpPass'
        ? {
            ...baseClaims,
            sub: profile.uen || '',
            sub_type: 'entity',
            sub_attributes: {
              entity_type: 'UEN',
              entity_reg_number: profile.uen || '',
              entity_coi: 'SG',
              ...(profile.entity_name
                ? { entity_name: profile.entity_name }
                : {}),
            },
            act: {
              sub: profile.uuid,
              sub_type: 'user',
              sub_attributes: {
                account_type: 'standard',
                identity_number: profile.nric,
                identity_coi: 'SG',
                name: profile.name || `USER ${profile.nric}`,
              },
            },
          }
        : {
            ...baseClaims,
            sub: profile.uuid,
            sub_type: 'user',
            sub_attributes: {
              // coi, type, name are all needed by Corppass
              account_type: 'standard',
              identity_number: profile.nric,
              identity_coi: 'SG',
              name: `USER ${profile.nric}`,
            },
          }

    return {
      access_token: generateAccessTokenForFapi({
        profile,
        authRequest,
        dpopJkt,
      }),
      id_token: await signAndEncrypt(id_token),
      token_type: 'DPoP',
      expires_in: FAPI_ACCESS_TOKEN_EXPIRY_SECONDS,
    }
  }

  async handleUserInfoRequest(req) {
    const accessToken = extractDpopAccessToken(req)
    const session = lookUpByAccessToken(accessToken)
    if (!session) throw invalidToken('Access token is invalid or has expired')

    const { profile, authRequest, dpopJkt } = session
    const { issuer, userinfo_endpoint } = FapiUtils.getFapiOpenIdConfiguration(
      req,
      this.idp,
    )

    try {
      await verifyDpop(req.headers['dpop'], dpopJkt, userinfo_endpoint, {
        expectedMethod: 'GET',
        accessToken,
      })
    } catch (error) {
      throw invalidDpopProof(error.message)
    }

    const userInfo = {
      iss: issuer,
      sub: this.idp === 'corpPass' ? profile.uen || '' : profile.uuid,
      aud: authRequest.client_id,
      iat: Math.floor(Date.now() / 1000),
    }

    if (this.idp === 'corpPass') {
      const expires_in = FapiUtils.idTokenConfiguration.TOKEN_EXPIRY
      userInfo.exp = Math.floor(Date.now() / 1000) + expires_in

      const requestedScopes = (authRequest.scope || '')
        .split(' ')
        .filter(Boolean)
      const hasEntityScope = requestedScopes.some((s) =>
        s.startsWith('entity.'),
      )
      const hasUserScope = requestedScopes.some((s) => s.startsWith('user.'))
      const hasCorppassScope = requestedScopes.some((s) =>
        s.startsWith('corppass.'),
      )
      const includeAuthInfo =
        requestedScopes.includes('authinfo') ||
        (!hasEntityScope && !hasUserScope && !hasCorppassScope)

      if (includeAuthInfo) {
        // Configurable via env vars; profile-level overrides take precedence
        const cpESrvcId =
          process.env.MOCKPASS_CORPPASS_ESRVCID || 'MOCK_CP_ESRVC_ID'
        const cpRole =
          profile.cpRole || process.env.MOCKPASS_CORPPASS_ROLE || 'MOCK_USER'
        // For entities with no Sub-UEN configured, CPEntID_SUB === parent UEN
        const cpEntIdSub = profile.subUen || profile.uen || ''

        userInfo.auth_info = JSON.stringify({
          Result_Set: {
            ESrvc_Row_Count: 1,
            ESrvc_Result: [
              {
                CPESrvcID: cpESrvcId,
                Auth_Result_Set: {
                  Row_Count: 1,
                  Row: [
                    {
                      CPEntID_SUB: cpEntIdSub,
                      CPRole: cpRole,
                      StartDate: '2020-01-01',
                      EndDate: '2099-12-31',
                      Parameter: [],
                    },
                  ],
                },
              },
            ],
          },
        })
      }

      if (hasEntityScope) {
        userInfo.entity_info = buildEntityInfo(profile, requestedScopes)
      }
      if (hasUserScope) {
        userInfo.person_info = buildCorpPassPersonInfo(profile, requestedScopes)
      }
      if (hasCorppassScope) {
        userInfo.corppass_info = buildCorpPassInfo(profile, requestedScopes)
      }
    } else {
      userInfo.person_info = buildPersonInfo(profile, authRequest.scope)
    }

    // An unreachable or keyless client JWKS is the caller's problem; a missing
    // ASP signing key is ours, and falls through to a 500.
    const signedUserInfo = await signWithAspSigningKey(userInfo)
    try {
      return await encryptForClient(signedUserInfo, 'A256GCM')
    } catch (error) {
      throw invalidRequest(error.message)
    }
  }
}

async function signAndEncrypt(payload) {
  return encryptForClient(await signWithAspSigningKey(payload), 'A256CBC-HS512')
}

async function signWithAspSigningKey(payload) {
  const signingKid = FapiUtils.FAPI_ASP_SIGNING_KID
  const fapiPrivateJwks = JSON.parse(
    fs.readFileSync(
      path.resolve(__dirname, FapiUtils.FAPI_ASP_PRIVATE_JWKS_PATH),
    ),
  )
  const fapiSigningPrivateKey = fapiPrivateJwks.keys.find(
    (item) => item.use === 'sig' && item.kid === signingKid,
  )
  if (!fapiSigningPrivateKey)
    throw new Error(`No signing key found for kid "${signingKid}"`)

  const signingKey = await jose.importJWK(fapiSigningPrivateKey, 'ES256')
  const signedProtectedHeader = {
    alg: 'ES256',
    typ: 'JWT',
    kid: signingKid,
  }
  return new jose.CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader(signedProtectedHeader)
    .sign(signingKey)
}

async function encryptForClient(signedJwt, enc) {
  let rpEncPublicKey
  if (FapiUtils.fapiClientConfiguration.client_jwks) {
    const jwks = await fetch(
      FapiUtils.fapiClientConfiguration.client_jwks,
    ).then((res) => res.json())
    if (!jwks.keys) throw new Error('Unable to fetch client jwks')
    rpEncPublicKey = jwks.keys.find((key) => key.use === 'enc')
  } else {
    rpEncPublicKey = JSON.parse(
      readFileSync(path.resolve(__dirname, FapiUtils.FAPI_RP_PUBLIC_JWKS_PATH)),
    )['keys'].find((key) => key.use === 'enc')
  }
  if (!rpEncPublicKey) throw new Error('No suitable encryption key found')

  const encKey = await jose.importJWK(rpEncPublicKey)
  const encryptionProtectedHeader = {
    alg: rpEncPublicKey.alg,
    typ: 'JWT',
    kid: rpEncPublicKey.kid,
    enc,
    cty: 'JWT',
  }
  return new jose.CompactEncrypt(new TextEncoder().encode(signedJwt))
    .setProtectedHeader(encryptionProtectedHeader)
    .encrypt(encKey)
}

function extractDpopAccessToken(req) {
  const authorization = req.get('authorization')
  if (!authorization) throw invalidToken('Missing Authorization header')

  const [scheme, token] = authorization.trim().split(' ')
  if (scheme !== 'DPoP' || !token)
    throw invalidToken('Authorization header must use the DPoP scheme')

  return token
}

// Only MyInfo persona profiles carry claims. The rest can answer for the uinfin
// they were created with, and nothing else.
function lookUpPersonAttribute(profile, attribute) {
  const claim = profile.claims && profile.claims[attribute]
  if (claim) return claim
  if (attribute === 'uinfin') return makeClaim(profile.nric)
  return makeUnavailableClaim()
}

function buildPersonInfo(profile, scope) {
  const requestedAttributes = scope
    .split(' ')
    .map((requested) =>
      FapiUtils.MyInfoPersonScopes.includes(requested)
        ? requested
        : resolveGranularScope(requested),
    )
    .filter(Boolean)

  const personInfo = {}
  for (const attribute of new Set(requestedAttributes)) {
    personInfo[attribute] = lookUpPersonAttribute(profile, attribute)
  }
  return personInfo
}

//Verification functions
async function verifyDpop(
  dpop,
  dpop_jkt,
  expectedEndpoint,
  { expectedMethod = 'POST', accessToken = null } = {},
) {
  if (!dpop && !dpop_jkt) throw new Error('Dpop or Dpop jkt is required')
  if (dpop) {
    const dpopToken = dpop.split(' ')[0]
    const [headerB64] = dpopToken.split('.')
    const header = JSON.parse(Buffer.from(headerB64, 'base64').toString())
    const jwk = header.jwk
    if (!jwk) throw new Error('DPoP header missing jwk')

    const requiredClaims = ['jti', 'iat', 'htu', 'htm']
    if (accessToken) requiredClaims.push('ath')

    let payload
    try {
      const key = await jose.importJWK(jwk, 'ES256')
      const verified = await jose.jwtVerify(dpopToken, key, {
        clockTolerance: FapiUtils.dpopConfiguration.DPOP_CLOCK_SKEW,
        requiredClaims,
      })
      payload = verified.payload
    } catch (error) {
      throw new Error(`Invalid DPoP token signature, ${error.message}`)
    }

    const { htu, htm, ath } = payload
    if (htu.toLowerCase() !== expectedEndpoint.toLowerCase()) {
      throw new Error('Invalid DPoP htu')
    }
    if (typeof htm !== 'string' || !htm) {
      throw new Error('DPoP htm must be a non-empty string')
    }
    if (htm.toUpperCase() !== expectedMethod) {
      throw new Error(`DPoP htm must be ${expectedMethod} for this endpoint`)
    }
    if (accessToken && ath !== FapiUtils.hashAccessToken(accessToken)) {
      throw new Error('Invalid DPoP ath')
    }
    const jwkThumbprint = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          crv: jwk.crv,
          kty: jwk.kty,
          x: jwk.x,
          y: jwk.y,
        }),
      )
      .digest('base64url')
    if (dpop_jkt && dpop_jkt !== jwkThumbprint)
      throw new Error('Invalid DPoP jkt')
    return jwkThumbprint
  }
  // if dpop_jkt was passed in, then we store it for later reference
  return dpop_jkt
}
async function verifyClientAssertion(req) {
  const { client_assertion, client_assertion_type } = req.body
  assert(client_assertion, 'Client assertion is required')
  assert(client_assertion_type, 'Client assertion type is required')
  if (
    client_assertion_type !==
    'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
  )
    throw new Error('Invalid client assertion type')
  let jwks
  if (FapiUtils.fapiClientConfiguration.client_jwks)
    jwks = await fetch(FapiUtils.fapiClientConfiguration.client_jwks).then(
      (res) => res.json(),
    )
  else
    jwks = JSON.parse(
      readFileSync(path.resolve(__dirname, FapiUtils.FAPI_RP_PUBLIC_JWKS_PATH)),
    )
  if (!jwks.keys) throw new Error('Unable to fetch client jwks')

  const [headerB64] = client_assertion.split('.')
  const header = JSON.parse(Buffer.from(headerB64, 'base64').toString())

  const verifyOpts = {
    algorithms: ['ES256'],
    clockTolerance: FapiUtils.dpopConfiguration.DPOP_CLOCK_SKEW,
    requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat', 'jti'],
  }

  let payload
  if (header.kid) {
    // if a kid is provided in the header, we assert a matching jwk
    const matchingJwk = jwks.keys.find((k) => k.kid === header.kid)
    if (!matchingJwk) throw new Error('No matching key found for kid')
    const key = await jose.importJWK(matchingJwk, 'ES256')
    const result = await jose
      .jwtVerify(client_assertion, key, verifyOpts)
      .catch(() => {
        throw new Error('Invalid client assertion signature')
      })
    payload = result.payload
  } else {
    // if no kid was provided, then we look for a usable key. this is consistent with
    // SP auth implementation/behaviour.
    for (const jwk of jwks.keys) {
      try {
        const key = await jose.importJWK(jwk, 'ES256')
        const result = await jose.jwtVerify(client_assertion, key, verifyOpts)
        payload = result.payload
        break
      } catch {
        /* empty */
      }
    }
    if (!payload) throw new Error('Invalid client assertion signature')
  }

  if (payload.aud !== FapiUtils.getFapiOpenIdConfiguration(req).issuer)
    throw new Error('Invalid client assertion aud')
  return payload.iss
}
function verifyParRequestBody(req, idp = 'singPass') {
  const {
    response_type,
    scope,
    state,
    nonce,
    client_id,
    redirect_uri,
    acr_values,
    code_challenge,
    code_challenge_method,
    authentication_context_type,
    authentication_context_message,
    redirect_uri_https_type,
  } = req.body

  verifyClientInfo(client_id, redirect_uri, redirect_uri_https_type)
  verifyStateAndNonce(state, nonce)
  verifyAllowedScopes(scope, idp)
  verifyAcrValues(acr_values)
  verifyResponseType(response_type)
  verifyCodeChallenge(code_challenge, code_challenge_method)
  verifyAuthenticationContext(
    authentication_context_type,
    authentication_context_message,
  )
}
function verifyAuthRequestBody(req, parRequest) {
  const { client_id, request_uri } = req.query
  if (!client_id) throw new Error('No Client ID in query')
  if (!request_uri) throw new Error('No Request URI in query')
  if (request_uri !== parRequest.request_uri)
    throw new Error('Request URI not found')
  if (client_id !== parRequest.client_id)
    throw new Error('Client ID does not match')
  if (!parRequest.scope.includes('openid'))
    throw new Error('Scope must include openid')
}
function verifyTokenRequestBody(req, authRequest) {
  const { grant_type, code, redirect_uri, code_verifier } = req.body
  assert(
    FapiUtils.SupportedGrantTypes.AUTHORIZATION_CODE.includes(grant_type),
    'Only authorization code grant type is supported',
  )
  assert(code, 'Authorization code is required')
  assert(redirect_uri, 'Redirect URI is required')
  if (redirect_uri !== authRequest.redirect_uri)
    throw new Error('Redirect URI does not match')
  verifyCodeVerifier(code_verifier, authRequest.code_challenge)
}
function verifyClientInfo(clientId, redirect_uri, redirect_uri_https_type) {
  /**
   * Since this is a demo, will not enforce client id and redirect uri must match, but must be provided.
   */
  assert(clientId, 'Client ID is required')
  assert(redirect_uri, 'Redirect URI is required')
  let parsedUri
  try {
    parsedUri = new URL(redirect_uri)
  } catch {
    throw new Error('Invalid redirect uri')
  }
  const { protocol } = parsedUri
  if (protocol !== 'https:' && protocol !== 'http:')
    throw new Error('Invalid redirect uri protocol')
  if (
    redirect_uri_https_type &&
    !FapiUtils.AllowedHttpsRedirectTypes.includes(redirect_uri_https_type)
  )
    throw new Error('Invalid redirect uri https type')
}
function verifyAllowedScopes(scope, idp = 'singPass') {
  assert(scope, 'Scope is required')
  const scopes = scope.split(' ')
  const isCorpPass = idp.toLowerCase() === 'corppass'
  const allowedList = isCorpPass
    ? FapiUtils.CorpPassSupportedScopes
    : FapiUtils.SupportedScopes
  for (const s of scopes) {
    if (isCorpPass) {
      if (!allowedList.includes(s) && !resolveCorpPassGranularScope(s)) {
        throw new Error(`Scope ${s} is not supported`)
      }
    } else {
      if (!allowedList.includes(s) && !resolveGranularScope(s)) {
        throw new Error(`Scope ${s} is not supported`)
      }
    }
  }
}

// CorpPass fine-grained scopes under entity.* (e.g. entity.basic_profile.name),
// user.* (e.g. user.name), or corppass.* (e.g. corppass.email).
function resolveCorpPassGranularScope(scope) {
  const [domain, attribute] = scope.split('.')
  if (!attribute) return null
  if (domain === 'entity') {
    if (attribute === 'identity') return 'basic_profile'
    return FapiUtils.MyInfoBusinessEntityScopes.includes(attribute)
      ? attribute
      : null
  }
  if (domain === 'user') {
    if (attribute === 'identity') return 'identity'
    return FapiUtils.MyInfoPersonScopes.includes(attribute) ? attribute : null
  }
  if (domain === 'corppass') {
    return FapiUtils.MyInfoBusinessCorpPassScopes.includes(attribute)
      ? attribute
      : null
  }
  return null
}

// Only MyInfo Business persona profiles carry entityClaims. Custom profiles
// can answer for the uen/entity_name they were created with, and nothing else.
function lookUpEntityAttribute(profile, attribute) {
  const claim = profile.entityClaims && profile.entityClaims[attribute]
  if (claim) {
    if (attribute === 'basic_profile' && profile.entity_name) {
      return {
        ...claim,
        name: makeClaim(profile.entity_name),
      }
    }
    return claim
  }
  if (attribute === 'basic_profile' && profile.uen) {
    return {
      uen: makeClaim(profile.uen),
      ...(profile.entity_name ? { name: makeClaim(profile.entity_name) } : {}),
    }
  }
  return makeUnavailableClaim()
}

function buildEntityInfo(profile, requestedScopes) {
  const requestedAttributes = requestedScopes
    .filter((s) => s.startsWith('entity.'))
    .map((s) => resolveCorpPassGranularScope(s))
    .filter(Boolean)

  const entityInfo = {}
  for (const attribute of new Set(requestedAttributes)) {
    entityInfo[attribute] = lookUpEntityAttribute(profile, attribute)
  }
  return entityInfo
}

function buildCorpPassPersonInfo(profile, requestedScopes) {
  const userAttrs = requestedScopes
    .filter((s) => s.startsWith('user.'))
    .flatMap((s) => {
      const attr = s.slice('user.'.length)
      return attr === 'identity' ? ['uinfin', 'name'] : [attr]
    })
  const mappedScopes = [...new Set(userAttrs)].join(' ') || 'uinfin name'
  const personInfo = buildPersonInfo(profile, mappedScopes)

  // Custom CorpPass profiles may omit MyInfo claims; fall back to profile.name
  if (personInfo.name && personInfo.name.unavailable && profile.name) {
    personInfo.name = makeClaim(profile.name)
  }
  return personInfo
}

function lookUpCorpPassAttribute(profile, attribute) {
  const claim = profile.corppassClaims && profile.corppassClaims[attribute]
  if (claim) return claim
  if (attribute === 'role' && profile.cpRole) return makeClaim(profile.cpRole)
  if (attribute === 'email' && profile.email) return makeClaim(profile.email)
  if (
    attribute === 'is_singpass_holder' &&
    typeof profile.isSingPassHolder === 'boolean'
  ) {
    return makeClaim(profile.isSingPassHolder)
  }
  return makeUnavailableClaim()
}

function buildCorpPassInfo(profile, requestedScopes) {
  const requestedAttributes = requestedScopes
    .filter((s) => s.startsWith('corppass.'))
    .map((s) => resolveCorpPassGranularScope(s))
    .filter(Boolean)

  const corppassInfo = {}
  for (const attribute of new Set(requestedAttributes)) {
    corppassInfo[attribute] = lookUpCorpPassAttribute(profile, attribute)
  }
  return corppassInfo
}

// Myinfo v4/v5 lets clients consent to a single field of a complex attribute
// with a dotted scope, e.g. vehicles.vehicleno or childrenbirthrecords.dob.
// Mockpass serves the whole parent attribute for any of its sub-scopes.
function resolveGranularScope(scope) {
  const [parent, subAttribute] = scope.split('.')
  if (!subAttribute) return null
  return FapiUtils.MyInfoPersonScopes.includes(parent) ? parent : null
}
function verifyStateAndNonce(state, nonce) {
  assert(state, 'State is required')
  if (/^[A-Za-z0-9/+_\-=.]{30,255}$/.test(state) === false)
    throw new Error('Invalid state')
  assert(nonce, 'Nonce is required')
  if (/^[A-Za-z0-9/+_\-=.]{30,255}$/.test(nonce) === false)
    throw new Error('Invalid nonce')
}
function verifyResponseType(responseType) {
  assert(responseType, 'Response type is required')
  if (!Object.values(FapiUtils.SupportedResponseTypes).includes(responseType))
    throw new Error('Invalid response type')
}
function verifyAcrValues(acrValue) {
  //Optional parameter
  if (!acrValue) return
  if (!FapiUtils.AllowedAcrValues.includes(acrValue)) {
    throw new Error('Invalid acr values')
  }
}
function verifyCodeChallenge(codeChallenge, codeChallengeMethod) {
  assert(codeChallenge, 'Code challenge is required')
  if (codeChallengeMethod !== 'S256')
    throw new Error('Invalid code challenge method')
  assert(codeChallenge, 'Code challenge is required')
  if (!/^[A-Za-z0-9\-_]{43,128}$/.test(codeChallenge))
    throw new Error(
      'Code challenge must be base64 encoded and at least 43 to 128 characters long',
    )
}
function verifyAuthenticationContext(
  authenticationContextType,
  authenticationContextMessage,
) {
  // for non-login apps, this is rejected if present, and since mockpass
  // won't have context of the app type, we just make it optional
  if (!authenticationContextType) return
  if (
    !FapiUtils.AllowedAuthenticationContextTypes.includes(
      authenticationContextType,
    )
  )
    throw new Error('Invalid authentication context type')

  // this is optional by SP FAPI spec, and should only be validated when provided.
  if (authenticationContextMessage && authenticationContextMessage.length > 100)
    throw new Error(
      'Authentication context message must be less than 100 characters',
    )
}
function verifyCodeVerifier(codeVerifier, codeChallenge) {
  const verifierSha256 = crypto
    .createHash('sha256')
    .update(codeVerifier)
    .digest('base64url')
  if (verifierSha256 !== codeChallenge)
    throw new Error('Code verifier and code challenge do not match')
}

module.exports = FapiService
