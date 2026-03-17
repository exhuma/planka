#!/bin/bash
# Creates the keycloak database alongside the planka database that Postgres
# already creates automatically (via POSTGRES_DB=planka).
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" <<-EOSQL
    CREATE DATABASE keycloak;
EOSQL
