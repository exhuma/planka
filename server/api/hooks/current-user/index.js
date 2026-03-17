/*!
 * Copyright (c) 2024 PLANKA Software GmbH
 * Licensed under the Fair Use License: https://github.com/plankanban/planka/blob/master/LICENSE.md
 */

/**
 * current-user hook
 *
 * @description :: A hook definition. Extends Sails by adding shadow routes, implicit actions,
 *                 and/or initialization logic.
 * @docs        :: https://sailsjs.com/docs/concepts/extending-sails/hooks
 */

module.exports = function defineCurrentUserHook(sails) {
  const TOKEN_PATTERN = /^Bearer /;
  const API_KEY_HEADER_NAME = 'x-api-key';

  // Attempts to authenticate a request using a JWT issued by an external
  // identity provider (e.g. a token obtained from Keycloak via a device-code
  // or client-credentials flow). Only runs when an asymmetric key is
  // configured (JWT_PUBLIC_KEY or JWT_JWKS_URI). Returns null on any failure
  // so the caller can treat the request as unauthenticated.
  const getExternalUserByToken = async (accessToken) => {
    const { jwtPublicKey, jwtJwksUri } = sails.config.custom;

    if (!jwtPublicKey && !jwtJwksUri) {
      return null;
    }

    let claims;
    try {
      claims = sails.helpers.utils.verifyExternalJwtToken(accessToken);
    } catch (error) {
      return null;
    }

    let user;
    try {
      user = await sails.helpers.users.getOrCreateOneWithExternalJwt({ claims });
    } catch (error) {
      sails.log.warn(`Failed to resolve user from external JWT: ${error}`);
      return null;
    }

    // Terms must be accepted once via the interactive UI before headless
    // access is permitted. Signal this to the route handler so it can
    // return a structured 403 rather than silently treating the caller as
    // unauthenticated.
    if (!sails.hooks.terms.isSignatureValid(user.termsSignature)) {
      return { termsRequired: true, user };
    }

    // No session row is created for external JWT callers — authentication is
    // stateless on this path. req.currentSession is intentionally left unset.
    return { session: null, user };
  };

  const getSessionAndUserByAccessToken = async (accessToken, httpOnlyToken) => {
    let payload;
    try {
      payload = sails.helpers.utils.verifyJwtToken(accessToken);
    } catch (error) {
      // HMAC verification failed — this is not a PLANKA-native session token.
      // Fall back to the external JWT path (device-code / machine-to-machine).
      return getExternalUserByToken(accessToken);
    }

    const session = await Session.qm.getOneUndeletedByAccessToken(accessToken);

    if (!session) {
      return null;
    }

    if (session.httpOnlyToken && httpOnlyToken !== session.httpOnlyToken) {
      return null;
    }

    const user = await User.qm.getOneById(payload.subject, {
      withDeactivated: false,
    });

    if (!user) {
      return null;
    }

    if (user.passwordChangedAt > payload.issuedAt) {
      return null;
    }

    return {
      session,
      user,
    };
  };

  const getUserByApiKey = (apiKey) => {
    const apiKeyHash = sails.helpers.utils.hash(apiKey);

    return User.qm.getOneActiveByApiKeyHash(apiKeyHash);
  };

  return {
    /**
     * Runs when this Sails app loads/lifts.
     */

    async initialize() {
      sails.log.info('Initializing custom hook (`current-user`)');
    },

    routes: {
      before: {
        '/api/*': {
          async fn(req, res, next) {
            const { authorization: authorizationHeader, [API_KEY_HEADER_NAME]: apiKey } =
              req.headers;

            if (authorizationHeader && TOKEN_PATTERN.test(authorizationHeader)) {
              const accessToken = authorizationHeader.replace(TOKEN_PATTERN, '');
              const { internalAccessToken } = sails.config.custom;
              sails.log.warn({ accessToken, internalAccessToken });

              if (internalAccessToken && accessToken === internalAccessToken) {
                sails.log.warn('Received request with internal access token');
                sails.log.warn(`Failed to resolve user from external JWT: ${error}`);
                req.currentUser = User.INTERNAL;
              } else {
                sails.log.warn('Received request with Bearer token, attempting authentication');
                const { httpOnlyToken } = req.cookies;

                const sessionAndUser = await getSessionAndUserByAccessToken(
                  accessToken,
                  httpOnlyToken,
                );
                sails.log.warn(JSON.stringify({ sessionAndUser }));

                if (sessionAndUser) {
                  if (sessionAndUser.termsRequired) {
                    return res.forbidden({ code: 'E_TERMS_REQUIRED' });
                  }

                  const { session, user } = sessionAndUser;

                  if (user.language) {
                    req.setLocale(user.language);
                  }

                  Object.assign(req, {
                    currentSession: session,
                    currentUser: user,
                  });

                  if (req.isSocket) {
                    if (session) {
                      sails.sockets.join(req, `@accessToken:${session.accessToken}`);
                    }

                    sails.sockets.join(req, `@user:${user.id}`);
                  }
                }
              }
            } else if (apiKey) {
              const user = await getUserByApiKey(apiKey);

              if (user) {
                if (user.language) {
                  req.setLocale(user.language);
                }

                req.currentUser = user;

                if (req.isSocket) {
                  sails.sockets.join(req, `@user:${user.id}`);
                }
              }
            }

            return next();
          },
        },
        '/attachments/*': {
          async fn(req, res, next) {
            const { accessToken, httpOnlyToken } = req.cookies;

            if (accessToken) {
              const sessionAndUser = await getSessionAndUserByAccessToken(
                accessToken,
                httpOnlyToken,
              );

              if (sessionAndUser) {
                const { session, user } = sessionAndUser;

                Object.assign(req, {
                  currentSession: session,
                  currentUser: user,
                });
              }
            } else {
              const { [API_KEY_HEADER_NAME]: apiKey } = req.headers;

              if (apiKey) {
                const user = await getUserByApiKey(apiKey);

                if (user) {
                  req.currentUser = user;
                }
              }
            }

            return next();
          },
        },
      },
    },
  };
};
