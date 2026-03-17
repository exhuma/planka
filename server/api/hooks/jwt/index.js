/*!
 * Copyright (c) 2024 PLANKA Software GmbH
 * Licensed under the Fair Use License: https://github.com/plankanban/planka/blob/master/LICENSE.md
 */

/**
 * jwt hook
 *
 * @description :: Pre-loads and caches public signing keys from a JWKS URI so that
 *                 verify-jwt-token can resolve them synchronously on the hot path.
 *                 Only active when JWT_JWKS_URI is configured.
 * @docs        :: https://sailsjs.com/docs/concepts/extending-sails/hooks
 */

const crypto = require('crypto');
const https = require('https');
const http = require('http');

const REFRESH_INTERVAL_MS = 60 * 60 * 1000; // 1 hour

module.exports = function defineJwtHook(sails) {
  // kid (string) -> crypto.KeyObject
  let keyMap = new Map();
  let refreshTimer = null;

  /**
   * Fetches the raw JWKS document from `uri`.
   *
   * @param {string} uri
   * @returns {Promise<object>}
   */
  function fetchJwks(uri) {
    return new Promise((resolve, reject) => {
      const client = uri.startsWith('https:') ? https : http;

      const req = client.get(uri, (res) => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          reject(new Error(`JWKS endpoint returned HTTP ${res.statusCode}`));
          return;
        }

        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          try {
            resolve(JSON.parse(data));
          } catch (err) {
            reject(new Error(`Failed to parse JWKS response: ${err.message}`));
          }
        });
      });

      req.on('error', reject);
      req.setTimeout(10000, () => {
        req.destroy(new Error('JWKS fetch timed out after 10 s'));
      });
    });
  }

  /**
   * Fetches the JWKS document, imports each signing key, and atomically
   * replaces the in-memory key map. Returns `true` on success.
   *
   * @returns {Promise<boolean>}
   */
  async function loadKeys() {
    const uri = sails.config.custom.jwtJwksUri;

    let jwks;
    try {
      jwks = await fetchJwks(uri);
      sails.log.debug(`JWT hook: Fetched JWKS from ${uri}: ${JSON.stringify(jwks)}`);
    } catch (error) {
      sails.log.warn(`JWT hook: Failed to fetch JWKS from ${uri}: ${error.message}`);
      return false;
    }

    if (!Array.isArray(jwks.keys)) {
      sails.log.warn(`JWT hook: JWKS response from ${uri} has no "keys" array`);
      return false;
    }

    const newMap = new Map();
    let loaded = 0;

    for (const jwk of jwks.keys) {
      if (!jwk.kid) {
        sails.log.verbose('JWT hook: Skipping JWK without kid');
        continue;
      }

      // Only import signature keys; skip encryption keys.
      if (jwk.use && jwk.use !== 'sig') {
        continue;
      }

      try {
        const keyObject = crypto.createPublicKey({ key: jwk, format: 'jwk' });
        newMap.set(jwk.kid, keyObject);
        loaded += 1;
      } catch (error) {
        sails.log.warn(`JWT hook: Failed to import JWK (kid: ${jwk.kid}): ${error.message}`);
      }
    }

    // Atomic swap — in-flight verifications continue against the old map.
    keyMap = newMap;
    sails.log.info(`JWT hook: Loaded ${loaded} signing key(s) from JWKS`);
    return true;
  }

  return {
    /**
     * Runs when this Sails app loads/lifts.
     */
    async initialize() {
      if (!this.isEnabled()) {
        return;
      }

      // PEM takes precedence over JWKS — see verify-jwt-token.js.
      if (sails.config.custom.jwtPublicKey) {
        sails.log.warn(
          'JWT hook: Both JWT_PUBLIC_KEY and JWT_JWKS_URI are set — ' +
            'JWT_PUBLIC_KEY takes precedence; JWKS will not be loaded.',
        );
        return;
      }

      sails.log.info('Initializing custom hook (`jwt`)');

      const success = await loadKeys();

      if (!success) {
        // Lift with a warning. The key map stays empty so every JWKS-path
        // verification will return invalidToken until the next refresh succeeds.
        sails.log.warn(
          'JWT hook: Could not load any keys at startup — ' +
            'JWKS verification will fail until the next refresh succeeds.',
        );
      }

      // Schedule periodic key refresh so rotated keys are picked up automatically.
      refreshTimer = setInterval(async () => {
        sails.log.verbose('JWT hook: Refreshing JWKS keys');
        await loadKeys();
      }, REFRESH_INTERVAL_MS);

      // Allow the Node process to exit cleanly even if the timer is still pending.
      if (refreshTimer.unref) {
        refreshTimer.unref();
      }
    },

    /**
     * Synchronously look up a cached public key by its `kid` header value.
     * Returns `null` when no key has been loaded for the given `kid`.
     *
     * @param {string} kid - The key ID from the JWT header.
     * @returns {crypto.KeyObject|null}
     */
    getSigningKey(kid) {
      return keyMap.get(kid) || null;
    },

    /**
     * Returns `true` when JWT_JWKS_URI is configured.
     *
     * @returns {boolean}
     */
    isEnabled() {
      return !!sails.config.custom.jwtJwksUri;
    },
  };
};
