#!/usr/bin/env bash
# Live smoke runs (contract §8.1): IMAGE started with start-dev, the realm
# built from core's flow tree (src/test/resources/smoke-realm.json)
# imported, /hub-data mounted from a temp dir, the authentication debug log
# on; then signin.py drives it. PYTHON = an interpreter with playwright
# installed (the x509 phase needs only the standard library).
#
#   run.sh          the passkey / password sign-in (Playwright, a CDP virtual authenticator)
#   run.sh x509     "x509 kinds": a test internal CA (root, a YubiKey CA, a
#                   browser CA, made with openssl here), their CRLs served as
#                   http://vault:8200/v1/pki_{int,file}/crl[/delta] from the
#                   host, Keycloak with core's x509 options (the traefik lookup,
#                   the proxy settings, the truststore directory, the CRL cache
#                   time); each leaf posted in Traefik's header. One more
#                   leaf of each kind is revoked in its own CA's CRL (D30).
#   run.sh impersonation
#                   "impersonation" (contract §8.1 "Impersonation"): root
#                   (lldap_admin) signs in with a password, the script writes
#                   impersonation.json, opens portcullis-impersonate/start
#                   with root's cookies and signs in to smoke as alice; the
#                   env PORTCULLIS_PORTAL_URL / PORTCULLIS_SIGNIN_URL set.
#   run.sh totp     "authenticator codes": the CONFIGURE_TOTP override, a
#                   code after a password, pc_method=totp, the replay refusal
#                   (pyotp, .github/smoke/requirements-totp.txt)
#   run.sh outage   "the user directory unavailable" (contract §8.1): the
#                   LDAP server stopped and started again
#   run.sh directory
#                   "directory people only" (contract §8.1): Keycloak-local
#                   accounts refused, refresh refused and sessions ended
#                   once a person's account stops being the directory's
#
# Every mode's people are LDAP people (contract §8.1 "Directory people
# only": the extension signs in nobody else): an LDAP server (GLAUTH_IMAGE,
# pinned; signin.py writes its config and starts / stops it) on a network of
# its own with Keycloak, and the realm gets an LDAP federation named lldap
# like core's (NO_CACHE, READ_ONLY, removeInvalidUsers, 5 s timeouts).
#
# Every mode starts Keycloak with
# --features-disabled=impersonation,ciba,token-exchange-standard, as core
# does (contract §8 "Stock impersonation off", §8.1 "Directory people only":
# CIBA and standard token exchange skip the sign-in flows).
#
# The admin password is random and only in the environment.
set -euo pipefail
IMAGE=${IMAGE:?image}
PYTHON=${PYTHON:-python3}
MODE=${1:-signin}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
umask 022
HUB_DATA=$(mktemp -d)
chmod 755 "$HUB_DATA"
KC_PORT=${SMOKE_KC_PORT:-18080} # another port on a shared host
export HUB_DATA KC_CONTAINER=${SMOKE_KC_CONTAINER:-kc-signin-smoke} KC_URL=http://localhost:$KC_PORT
KC_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 24)
export KC_BOOTSTRAP_ADMIN_PASSWORD KC_BOOTSTRAP_ADMIN_USERNAME=smoke
PKI=""
cleanup() {
  [ -n "${SMOKE_KEEP:-}" ] && return
  docker rm -f "$KC_CONTAINER" ${SMOKE_LDAP_CONTAINER:+"$SMOKE_LDAP_CONTAINER"} >/dev/null 2>&1 || true
  [ -z "${SMOKE_NET:-}" ] || docker network rm "$SMOKE_NET" >/dev/null 2>&1 || true
  rm -rf "$HUB_DATA" ${PKI:+"$PKI"} ${SMOKE_LDAP_DIR:+"$SMOKE_LDAP_DIR"}
}
trap cleanup EXIT

# A CA in dir $1: key, self-signed (no $3) or signed by CA dir $3, subject $2.
make_ca() {
  local dir=$1 subject=$2 parent=${3:-}
  mkdir -p "$dir"
  openssl ecparam -name prime256v1 -genkey -noout -out "$dir/key.pem"
  printf 'basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$dir/ext.cnf"
  if [ -z "$parent" ]; then
    openssl req -new -x509 -key "$dir/key.pem" -subj "$subject" -days 2 -sha256 \
      -addext 'basicConstraints=critical,CA:true' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$dir/cert.pem"
  else
    openssl req -new -key "$dir/key.pem" -subj "$subject" -out "$dir/req.pem"
    openssl x509 -req -in "$dir/req.pem" -CA "$parent/cert.pem" -CAkey "$parent/key.pem" -CAcreateserial \
      -days 2 -sha256 -extfile "$dir/ext.cnf" -out "$dir/cert.pem" 2>/dev/null
  fi
  : > "$dir/index.txt"
  echo 01 > "$dir/crlnumber"
  printf '[ca]\ndefault_ca=d\n[d]\ndatabase=%s/index.txt\ncrlnumber=%s/crlnumber\ndefault_md=sha256\ndefault_crl_days=1\n' "$dir" "$dir" > "$dir/ca.cnf"
}

# A client leaf for username $2 from CA dir $1, into $3 (PEM).
make_leaf() {
  local ca=$1 cn=$2 out=$3
  openssl ecparam -name prime256v1 -genkey -noout -out "$out.key"
  openssl req -new -key "$out.key" -subj "/CN=$cn" -out "$out.req"
  printf 'basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid\n' > "$out.ext"
  openssl x509 -req -in "$out.req" -CA "$ca/cert.pem" -CAkey "$ca/key.pem" -CAcreateserial \
    -days 1 -sha256 -extfile "$out.ext" -out "$out" 2>/dev/null
  rm -f "$out.key" "$out.req" "$out.ext"
}

export SMOKE_NET=smoke-$MODE-$$ SMOKE_LDAP_CONTAINER=smoke-ldap-$$ SMOKE_LDAP_DIR
export GLAUTH_IMAGE=${GLAUTH_IMAGE:-docker.io/glauth/glauth:v2.5.5@sha256:075172abb6bbb675994c426c9f0eddd010cabb3a93dd44c45956e1bb206c5590}
SMOKE_LDAP_DIR=$(mktemp -d)
chmod 755 "$SMOKE_LDAP_DIR"
docker network create "$SMOKE_NET" >/dev/null
extra=(--network "$SMOKE_NET")
if [ "$MODE" = x509 ]; then
  PKI=$(mktemp -d)
  chmod 755 "$PKI"
  make_ca "$PKI/root" "/CN=smoke.example Root CA"
  make_ca "$PKI/int" "/CN=smoke.example YubiKey Certificate CA" "$PKI/root"
  make_ca "$PKI/file" "/CN=smoke.example Browser Certificate CA" "$PKI/root"
  mkdir -p "$PKI/truststore" "$PKI/leaves"
  make_leaf "$PKI/int" alice "$PKI/leaves/yubikey.pem"
  make_leaf "$PKI/file" alice "$PKI/leaves/browser.pem"
  # D30: one more leaf of each kind, revoked in its own CA's CRL.
  make_leaf "$PKI/int" alice "$PKI/leaves/yubikey-revoked.pem"
  make_leaf "$PKI/file" alice "$PKI/leaves/browser-revoked.pem"
  for ca in int file; do
    case $ca in int) gone=yubikey-revoked ;; *) gone=browser-revoked ;; esac
    openssl ca -config "$PKI/$ca/ca.cnf" -keyfile "$PKI/$ca/key.pem" -cert "$PKI/$ca/cert.pem" \
      -revoke "$PKI/leaves/$gone.pem" 2>/dev/null
    openssl ca -gencrl -config "$PKI/$ca/ca.cnf" -keyfile "$PKI/$ca/key.pem" -cert "$PKI/$ca/cert.pem" -out "$PKI/$ca/crl.pem" 2>/dev/null
    openssl crl -in "$PKI/$ca/crl.pem" -outform DER -out "$PKI/$ca/crl.der"
    serial=$(openssl x509 -in "$PKI/leaves/$gone.pem" -noout -serial | cut -d= -f2)
    if ! openssl crl -in "$PKI/$ca/crl.pem" -noout -text | tr -d ' ' | grep -qix "serialnumber:$serial"; then
      echo "::error::the $ca CRL doesn't list the revoked leaf $serial"
      exit 1
    fi
  done
  cat "$PKI/root/cert.pem" "$PKI/int/cert.pem" "$PKI/file/cert.pem" > "$PKI/truststore/portcullis-ca-chain.pem"
  cp "$PKI/int/cert.pem" "$PKI/truststore/portcullis-yubikey-ca.pem"
  cp "$PKI/file/cert.pem" "$PKI/truststore/portcullis-browser-ca.pem"
  chmod 644 "$PKI"/truststore/*
  # Only the CA certificates and CRLs leave this script; the CA keys are deleted now.
  rm -f "$PKI"/*/key.pem
  export SMOKE_PKI=$PKI
  # Core's keycloak command (docker-compose.yml): the traefik lookup, proxy
  # headers trusted only from the proxy's address (here: the bridge's
  # gateway, where the published port's connections come from), the
  # truststore directory and the CRL cache time.
  trusted=${SMOKE_PROXY_TRUSTED:-$(docker network inspect "$SMOKE_NET" -f '{{(index .IPAM.Config 0).Gateway}}')}
  extra+=(--add-host=vault:host-gateway
    -v "$PKI/truststore:/opt/keycloak/conf/truststores/portcullis:ro")
  kc_args=(--proxy-headers=xforwarded "--proxy-trusted-addresses=$trusted"
    --spi-x509cert-lookup--provider=traefik
    --truststore-paths=/opt/keycloak/conf/truststores/portcullis
    --spi-crl-storage--infinispan--cache-time=60)
  echo "x509 kinds: proxy headers trusted from $trusted"
elif [ "$MODE" = totp ]; then
  export PORTCULLIS_SIGNIN_URL=http://localhost:18081/signin
  extra+=(-e PORTCULLIS_SIGNIN_URL)
  kc_args=()
elif [ "$MODE" = outage ]; then
  kc_args=(--log-level=INFO,org.keycloak.authentication:debug,eu.portcullis.signin.DirectoryOutage:debug,eu.portcullis.signin.DirectoryOutageCookies:debug)
elif [ "$MODE" = impersonation ]; then
  export PORTCULLIS_PORTAL_URL=http://localhost:18081/portal/ PORTCULLIS_SIGNIN_URL=http://localhost:18081/signin
  extra+=(-e PORTCULLIS_PORTAL_URL -e PORTCULLIS_SIGNIN_URL)
  kc_args=()
else
  kc_args=()
fi
kc_args+=(--features-disabled=impersonation,ciba,token-exchange-standard)

# The LDAP pool as installs run it: core's compose and chart give Keycloak
# -Dcom.sun.jndi.ldap.connect.pool.timeout=10000 (idle pooled connections
# dropped after 10 s). It is a JVM property: Keycloak 26.8.1's LDAP
# component has no setting for it (LDAPContextManager reads only
# connectionPooling). pool.debug=fine logs each pooled connection's
# create / use / expire / remove to stderr, shown only on a failure.
export JAVA_OPTS_APPEND="-Dcom.sun.jndi.ldap.connect.pool.timeout=10000 -Dcom.sun.jndi.ldap.connect.pool.debug=fine"

docker rm -f "$KC_CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$KC_CONTAINER" -p "127.0.0.1:$KC_PORT:8080" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME -e KC_BOOTSTRAP_ADMIN_PASSWORD -e JAVA_OPTS_APPEND \
  -v "$root/src/test/resources/smoke-realm.json:/opt/keycloak/data/import/portcullis.json:ro" \
  -v "$HUB_DATA:/hub-data:ro" \
  ${extra[@]+"${extra[@]}"} \
  "$IMAGE" start-dev --import-realm --log-level=INFO,org.keycloak.authentication:debug ${kc_args[@]+"${kc_args[@]}"} >/dev/null
for _ in $(seq 1 90); do
  if curl -fsS -o /dev/null "$KC_URL/realms/portcullis/.well-known/openid-configuration" 2>/dev/null; then break; fi
  sleep 2
done
if ! curl -fsS -o /dev/null "$KC_URL/realms/portcullis/.well-known/openid-configuration"; then
  docker logs "$KC_CONTAINER" 2>&1 | tail -80
  echo "::error::Keycloak didn't import the smoke realm"
  exit 1
fi
rc=0
if [ "$MODE" = x509 ] || [ "$MODE" = impersonation ] || [ "$MODE" = totp ] || [ "$MODE" = outage ] || [ "$MODE" = directory ]; then
  "$PYTHON" "$here/signin.py" "$MODE" || rc=$?
else
  "$PYTHON" "$here/signin.py" || rc=$?
fi
# The LDAP reply watch (contract §8.1, HA follow-ups 4, item 2) is the
# factory of the federation's connections in the image's own JVM: its line
# once JNDI loaded it (the jar on the boot class path, its jndi.properties).
# (grep reads the whole log: with -q it would stop at the match and
# pipefail would count docker's SIGPIPE.)
if [ "$rc" = 0 ] && [ "$MODE" = outage ] && ! docker logs "$KC_CONTAINER" 2>&1 | grep -F "portcullis: LDAP connections without a reply in " >/dev/null; then
  echo "::error::the LDAP reply watch isn't the federation's socket factory (no line from it in Keycloak's log)"
  rc=1
fi
# On a failure, everything needed to tell why (never to make a check pass):
# the refusals Keycloak logged (an impersonation start names its reason),
# LDAP unavailability, then Keycloak's and the LDAP server's full logs.
if [ "$rc" != 0 ]; then
  echo "── smoke $MODE failed: Keycloak's refusals and LDAP errors ──"
  docker logs "$KC_CONTAINER" 2>&1 | grep -E "portcullis: impersonation .* refused|refused|StorageUnavailable|LDAP server is unavailable|CommunicationException|Connection closed|connection closed" || echo "(none logged)"
  echo "::group::Keycloak's full log ($KC_CONTAINER)"
  docker logs "$KC_CONTAINER" 2>&1 || true
  echo "::endgroup::"
  if [ -n "${SMOKE_LDAP_CONTAINER:-}" ]; then
    echo "::group::the LDAP server's full log ($SMOKE_LDAP_CONTAINER)"
    docker logs "$SMOKE_LDAP_CONTAINER" 2>&1 || echo "(the LDAP server's container is gone)"
    echo "::endgroup::"
  fi
fi
exit "$rc"
