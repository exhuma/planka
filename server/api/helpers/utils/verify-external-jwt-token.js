/*!
 * Copyright (c) 2024 PLANKA Software GmbH
 * Licensed under the Fair Use License: https://github.com/plankanban/planka/blob/master/LICENSE.md
 */

const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Asymmetric algorithms accepted for externally-issued tokens (PEM / JWKS).
const ASYMMETRIC_ALGORITHMS = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
];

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
 * Resolves the asymmetric signing key for the given raw token string.
 * Evaluation order:
 *
 *   1. JWT_PUBLIC_KEY — PEM public key supplied directly.
 *   2. JWT_JWKS_URI   — key fetched from the cache maintained by the `jwt`
 *                       Sails hook, looked up by the `kid` token header claim.
 *
 * Throws an invalidToken exit-compatible object if neither is configured or
 * if the JWKS key cannot be found.
 *
 * @param {string} token - The raw JWT string.
 * @returns {crypto.KeyObject}
 */
function resolveAsymmetricKey(token) {
  const { jwtPublicKey, jwtJwksUri } = sails.config.custom;

  if (jwtPublicKey) {
    return getPemPublicKey();
  }

  if (jwtJwksUri) {
    // jwt.decode is used only for header extraction; the cryptographic
    // verification is performed by jwt.verify in the calling fn().
    const decoded = jwt.decode(token, { complete: true });
    const kid = decoded && decoded.header && decoded.header.kid;

    if (!kid) {
      throw {
        invalidToken: new Error('Token header is missing `kid`; required for JWKS verification'),
      };
    }

    const signingKey = sails.hooks.jwt.getSigningKey(kid);

    if (!signingKey) {
      throw { invalidToken: new Error(`No JWKS key found for kid "${kid}"`) };
    }

    return signingKey;
  }

  throw {
    invalidToken: new Error('No asymmetric key configured; set JWT_PUBLIC_KEY or JWT_JWKS_URI'),
  };
}

/**
 * Verifies a JWT token issued by an external identity provider (e.g. the
 * access token produced by a Keycloak device-code or client-credentials flow).
 *
 * Unlike verify-jwt-token, which handles PLANKA-native HMAC session tokens,
 * this helper:
 *
 *   - Requires an asymmetric key (JWT_PUBLIC_KEY or JWT_JWKS_URI).
 *   - Returns the full decoded claims payload so that the caller can extract
 *     user attributes (email, name, roles, etc.) for account linking.
 *   - Still enforces the configured jwtAudience and jwtIssuer claims.
 */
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
    const signingKey = resolveAsymmetricKey(inputs.token);

    const verifyOptions = {
      algorithms: ASYMMETRIC_ALGORITHMS,
      audience: sails.config.custom.jwtAudience,
      issuer: sails.config.custom.jwtIssuer,
    };

    let payload;
    try {
      payload = jwt.verify(inputs.token, signingKey, verifyOptions);
    } catch (error) {
      throw { invalidToken: error };
    }

    // Return the full payload so the caller can extract identity claims
    // (email, name, preferred_username, groups, sub, etc.).
    return payload;
  },
};
