/*!
 * Copyright (c) 2024 PLANKA Software GmbH
 * Licensed under the Fair Use License: https://github.com/plankanban/planka/blob/master/LICENSE.md
 */

const jwt = require('jsonwebtoken');

// This helper verifies PLANKA-native session tokens, which are always signed
// with the symmetric session secret (HMAC). It is intentionally HMAC-only.
// External IDP tokens (e.g. from a device-code flow) are verified separately
// by the verify-external-jwt-token helper, which owns the asymmetric path.
const HMAC_ALGORITHMS = ['HS256', 'HS384', 'HS512'];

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
    // Audience and issuer are always enforced. Both are guaranteed to be
    // non-null (resolved from their JWT_*/OIDC_* env vars or baseUrl in
    // custom.js). Existing tokens without these claims will be rejected,
    // requiring users to re-authenticate.
    const verifyOptions = {
      algorithms: HMAC_ALGORITHMS,
      audience: sails.config.custom.jwtAudience,
      issuer: sails.config.custom.jwtIssuer,
    };

    let payload;
    try {
      payload = jwt.verify(inputs.token, sails.config.session.secret, verifyOptions);
    } catch (error) {
      throw { invalidToken: error };
    }

    return {
      subject: payload.sub,
      issuedAt: new Date(payload.iat * 1000),
    };
  },
};
