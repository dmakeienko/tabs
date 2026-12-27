#!/bin/sh
set -eu
password='Passw0rd!'
tls=/var/lib/samba/private/tls

if [ ! -f /etc/samba/smb.conf ]; then
  samba-tool domain provision --realm=CORP.EXAMPLE.COM --domain=CORP --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --adminpass="$password" \
    --option="vfs objects = dfs_samba4 acl_xattr xattr_tdb"

  mkdir -p "$tls"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=tabs-dev-ca \
    -keyout "$tls/ca.key" -out "$tls/ca.pem"
  openssl req -newkey rsa:2048 -nodes -subj /CN=dc1.corp.example.com -keyout "$tls/key.pem" -out /tmp/csr.pem
  echo 'subjectAltName=DNS:localhost,DNS:dc1.corp.example.com,IP:127.0.0.1' > /tmp/ext
  openssl x509 -req -in /tmp/csr.pem -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial \
    -days 3650 -extfile /tmp/ext -out "$tls/cert.pem"
  chmod 600 "$tls/key.pem"
  sed -i "/^\[global\]/a tls enabled = yes\ntls keyfile = $tls/key.pem\ntls certfile = $tls/cert.pem\ntls cafile = $tls/ca.pem" /etc/samba/smb.conf

  samba-tool user create svc-tabs "$password"
fi
cp "$tls/ca.pem" /certs/ca.pem

samba --foreground --no-process-group &
pid=$!
dns() {
  samba-tool dns add 127.0.0.1 corp.example.com "$@" -U "Administrator%$password"
}
if [ ! -f /var/lib/samba/seeded ]; then
  until dns web.apps A 10.0.0.1; do sleep 2; done
  dns api.apps AAAA 2001:db8::1
  dns www.apps CNAME web.apps.corp.example.com
  dns '*.apps' A 10.0.0.2
  dns test-web.apps A 10.0.0.3
  touch /var/lib/samba/seeded
fi
touch /tmp/ready
wait "$pid"
