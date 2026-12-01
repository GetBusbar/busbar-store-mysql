#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SERVICE_INIT for conformance-kind-mysql and conformance-kind-mariadb only.
# Both official service images include /etc/mysql/conf.d/*.cnf. Restart after
# installing the fixture so MariaDB also enables TLS (it starts without it).
# TLS: busbar-ci draws the test PKI for this job (SERVICE_TLS, the leg's SERVICE_PRE) in $CI_PROJECT_DIR/.service-tls:
# a CA whose key is deleted once it signs, and the server certificate it signed for 127.0.0.1 and localhost. Nothing
# is committed; the cases trust that CA through {env:BUSBAR_TEST_SERVICE_CA_PEM}.
set -eu
cd "$(dirname "$0")/../.."

if docker exec service sh -c 'command -v mariadb >/dev/null'; then
  client=mariadb
  verify='--ssl-verify-server-cert'
else
  client=mysql
  verify='--ssl-mode=VERIFY_IDENTITY'
fi
export MYSQL_FIXTURE_CLIENT="$client"
timeout 180 sh -c 'until docker exec -e MYSQL_PWD=busbar service "$MYSQL_FIXTURE_CLIENT" -uroot -Nse "SELECT 1" >/dev/null 2>&1; do sleep 1; done'

tls=/var/lib/mysql/busbar-ci-tls
docker exec service mkdir -p "$tls"
for f in ca.pem server.pem server.key; do
  docker cp "$CI_PROJECT_DIR/.service-tls/$f" "service:$tls/$f"
done
docker exec service sh -c "chown -R mysql:mysql '$tls' && chmod 0700 '$tls' && chmod 0600 '$tls/server.key'"
docker exec -i service sh -c 'cat > /etc/mysql/conf.d/busbar-conformance-tls.cnf' <<EOF
[mysqld]
ssl-ca=$tls/ca.pem
ssl-cert=$tls/server.pem
ssl-key=$tls/server.key
require_secure_transport=ON
EOF
docker restart service >/dev/null

# Connect as the same user and verify the same IP SAN/root the plugin uses.
# This also primes MySQL's caching_sha2_password cache over verified TLS.
export MYSQL_FIXTURE_VERIFY="$verify"
timeout 180 sh -c 'until docker exec -e MYSQL_PWD=busbar service "$MYSQL_FIXTURE_CLIENT" -h127.0.0.1 -ubusbar "$MYSQL_FIXTURE_VERIFY" --ssl-ca=/var/lib/mysql/busbar-ci-tls/ca.pem -Nse "SELECT 1" >/dev/null 2>&1; do sleep 1; done' || {
  echo 'INIT FAIL: MySQL/MariaDB does not serve verified TLS on 127.0.0.1:3306' >&2
  docker logs --tail 50 service >&2
  exit 1
}

# suites/store.rs opens a fresh instance for each case; sharing one database
# would leak earlier cases' state into later cases. store-check never opens.
for db in store-info store-8.1 store-8.2 store-8.2b store-8.2c store-8.3 store-8.4 store-c13 store-c20 store-atomic; do
  docker exec -e MYSQL_PWD=busbar service "$client" -uroot -e "CREATE DATABASE \`$db\`; GRANT ALL ON \`$db\`.* TO 'busbar'@'%';"
done
