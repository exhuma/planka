/*!
 * Copyright (c) 2024 PLANKA Software GmbH
 * Licensed under the Fair Use License: https://github.com/plankanban/planka/blob/master/LICENSE.md
 */

/**
 * users/get-or-create-one-with-external-jwt
 *
 * Resolves, links, or creates a PLANKA user from the claims of a pre-verified
 * external JWT (e.g. one issued by Keycloak via a device-code or
 * client-credentials flow).
 *
 * This helper mirrors get-or-create-one-with-oidc in its account-linking
 * behaviour, but receives an already-decoded claims object instead of an
 * authorization code — the cryptographic verification has already been
 * performed upstream by verify-external-jwt-token.
 *
 * Lookup / creation order:
 *   1. IdentityProviderUser by (jwtIssuer, claims.sub)  — fastest path for
 *      returning users.
 *   2. User by email                                     — links an existing
 *      PLANKA account on first use.
 *   3. Create a new User + IdentityProviderUser pair     — for genuinely new
 *      identities.
 *
 * The issuer stored in IdentityProviderUser is sails.config.custom.jwtIssuer
 * (the JWT_ISSUER env var / baseUrl fallback). When JWT_ISSUER is set to the
 * same value as OIDC_ISSUER, interactive OIDC logins and headless JWT logins
 * share the same IdentityProviderUser record seamlessly.
 */

module.exports = {
  inputs: {
    claims: {
      type: 'ref',
      required: true,
    },
  },

  exits: {
    missingValues: {},
    emailAlreadyInUse: {},
    usernameAlreadyInUse: {},
    activeLimitReached: {},
  },

  async fn(inputs) {
    const { claims } = inputs;

    const email = _.get(claims, sails.config.custom.oidcEmailAttribute);
    const name = _.get(claims, sails.config.custom.oidcNameAttribute);

    if (!email || !name) {
      throw 'missingValues';
    }

    let role = User.Roles.BOARD_USER;
    if (!sails.config.custom.oidcIgnoreRoles) {
      const claimsRoles = _.get(claims, sails.config.custom.oidcRolesAttribute);

      if (Array.isArray(claimsRoles)) {
        // Use a Set here to avoid quadratic time complexity.
        const claimsRolesSet = new Set(claimsRoles);

        const foundRole = [User.Roles.ADMIN, User.Roles.PROJECT_OWNER, User.Roles.BOARD_USER].find(
          (roleItem) => {
            const configRoles = sails.config.custom[`oidc${_.upperFirst(roleItem)}Roles`];

            if (configRoles.includes('*')) {
              return true;
            }

            return configRoles.some((configRole) => claimsRolesSet.has(configRole));
          },
        );

        if (foundRole) {
          role = foundRole;
        }
      }
    }

    const values = {
      email,
      role,
      name,
      isSsoUser: true,
    };

    if (!sails.config.custom.oidcIgnoreUsername) {
      values.username = _.get(claims, sails.config.custom.oidcUsernameAttribute);
    }

    // The issuer key used for IdentityProviderUser records is jwtIssuer —
    // the verified `iss` claim value that the token must carry. When
    // JWT_ISSUER matches OIDC_ISSUER (the typical setup), this record is
    // shared with the interactive OIDC login path.
    const issuer = sails.config.custom.jwtIssuer;
    const { sub } = claims;

    // This whole block technically needs to be executed in a transaction
    // with SERIALIZABLE isolation level (but Waterline does not support
    // that), so this will result in errors if for example users are deleted
    // concurrently with an external JWT login.
    let identityProviderUser = await IdentityProviderUser.qm.getOneByIssuerAndSub(issuer, sub);

    let user;
    let isCreated = false;

    if (identityProviderUser) {
      user = await User.qm.getOneById(identityProviderUser.userId);
    } else {
      // No IDP/User mapping exists yet. Try to link to an existing account by
      // email so that a user who has previously logged in interactively does
      // not end up with a duplicate account.
      user = await User.qm.getOneByEmail(values.email);

      if (!user) {
        // Genuinely new identity — create a PLANKA account.
        user = await sails.helpers.users.createOne
          .with({
            values,
            actorUser: User.OIDC,
          })
          .intercept('usernameAlreadyInUse', 'usernameAlreadyInUse')
          .intercept('activeLimitReached', 'activeLimitReached');

        isCreated = true;
      }

      // Record the IDP↔User mapping so that subsequent requests hit the fast
      // path (step 1 above) rather than re-scanning by email.
      identityProviderUser = await IdentityProviderUser.qm.createOne({
        userId: user.id,
        issuer,
        sub: sub || `${user.id}@${issuer}`,
      });
    }

    if (!isCreated) {
      values.isDeactivated = false;

      const updateFieldKeys = ['email', 'name', 'isSsoUser', 'isDeactivated'];
      if (!sails.config.custom.oidcIgnoreUsername) {
        updateFieldKeys.push('username');
      }
      if (!sails.config.custom.oidcIgnoreRoles) {
        updateFieldKeys.push('role');
      }

      const updateValues = {};
      // eslint-disable-next-line no-restricted-syntax
      for (const k of updateFieldKeys) {
        if (values[k] !== user[k]) updateValues[k] = values[k];
      }

      if (Object.keys(updateValues).length > 0) {
        user = await sails.helpers.users.updateOne
          .with({
            record: user,
            values: updateValues,
            actorUser: User.OIDC,
          })
          .intercept('emailAlreadyInUse', 'emailAlreadyInUse')
          .intercept('usernameAlreadyInUse', 'usernameAlreadyInUse')
          .intercept('activeLimitReached', 'activeLimitReached');
      }
    }

    return user;
  },
};
