/*!
 * Copyright (c) 2024 PLANKA Software GmbH
 * Licensed under the Fair Use License: https://github.com/plankanban/planka/blob/master/LICENSE.md
 */

const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Asymmetric algorithms accepted when a PEM public key or JWKS key is used.
const ASYMMETRIC_ALGORITHMS = [
  'RS256', 'RS384', 'RS512',
  'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512',
];

// Symmetric algorithms accepted on the legacy HMAC path (session.secret).
const HMAC_ALGORITHMS = ['HS256', 'HS384', 'HS512'];

// Lazily-parsed crypto.KeyObject for JWT_PUBLIC_KEY. Populated on first use
// and reused for every subsequent verification to avoid repeated PEM parsing.
let _pemPublicKey = null;

/**
 * Returns a crypto.KeyObject parsed from sails.config.custom.jwtPublicKey.
 * Throws an invalidToken exit-compatible object if the PEM is malformed.
 */
function getPemPublicKey() {
  if (_pemPublicKey) {
    return _pemPublicKey;
  }

  try {
    _pemPublicKey = crypto.createPublicKey(sails.config.custom.jwtPublicKey);
  } catch (error) {
    throw { invalidToken: error };
  }

  return _pemPublicKey;
}

/**
 * Resolves the signing key and accepted algorithm list for the given raw token
 * string. Evaluation order mirrors the precedence documented in custom.js:
 *
 *   1. JWT_PUBLIC_KEY — asymmetric PEM key supplied directly.
 *   2. JWT_JWKS_URI   — public key fetched and cached by the `jwt` Sails hook,
 *                       looked up by the `kid` field in the token header.
 *   3. Neither        — symmetric session secret (HMAC, backwards-compatible).
 *
 * Throws an invalidToken exit-compatible object when JWKS key lookup fails.
 *
 * @param {string} token - The raw JWT string.
 * @returns {{ signingKey: string|crypto.KeyObject, algorithms: string[] }}
 */
function resolveSigningKey(token) {
  const { jwtPublicKey, jwtJwksUri } = sails.config.custom;

  if (jwtPublicKey) {
    return { signingKey: getPemPublicKey(), algorithms: ASYMMETRIC_ALGORITHMS };
  }

  if (jwtJwksUri) {
    // jwt.decode is used only for header extraction; the cryptographic
    // verification is performed by jwt.verify in the calling fn().
    const decoded = jwt.decode(token, { complete: true });
    const kid = decoded && decoded.header && decoded.header.kid;

    if (!kid) {
      throw { invalidToken: new Error('Token header is missing `kid`; required for JWKS verification') };
    }

    const signingKey = sails.hooks.jwt.getSigningKey(kid);

    if (!signingKey) {
      throw { invalidToken: new Error(`No JWKS key found for kid "${kid}"`) };
    }

    return { signingKey, algorithms: ASYMMETRIC_ALGORITHMS };
  }

  // Fall back to the symmetric session secret. This is the original behaviour
  // and maintains full backwards compatibility with tokens issued by Planka.
  return { signingKey: sails.config.session.secret, algorithms: HMAC_ALGORITHMS };
}

module.exports = {
  sync: true,

  inputs: {
    token: {
      type: 'string',
      required: true,
    },
  },

  exits: {
    invalidToken: {},
  },

  fn(inputs) {
    const { signingKey, algorithms } = resolveSigningKey(inputs.token);

    // Audience and issuer are always enforced. Both are guaranteed to be
    // non-null (resolved from their JWT_*/OIDC_* env vars or baseUrl in
    // custom.js). Existing tokens without these claims will be rejected,
    // requiring users to re-authenticate.
    const verifyOptions = {
      algorithms,
      audience: sails.config.custom.jwtAudience,
      issuer: sails.config.custom.jwtIssuer,
    };

    let payload;
    try {
      payload = jwt.verify(inputs.token, signingKey, verifyOptions);
    } catch (error) {
      throw { invalidToken: error };
    }

    return {
      subject: payload.sub,
      issuedAt: new Date(payload.iat * 1000),
    };
  },
};
