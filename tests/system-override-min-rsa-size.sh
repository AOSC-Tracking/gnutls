#!/bin/sh

# Copyright (C) 2022 Red Hat, Inc.
#
# Author: Daiki Ueno, Alexander Sosedkin
#
# This file is part of GnuTLS.
#
# GnuTLS is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 3 of the License, or (at
# your option) any later version.
#
# GnuTLS is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>

if test "${GNUTLS_FORCE_FIPS_MODE}" = 1;then
	echo "Cannot run in FIPS140-2 mode"
	exit 77
fi

: ${srcdir=.}
: ${CERTTOOL=../src/certtool${EXEEXT}}

export GNUTLS_SYSTEM_PRIORITY_FAIL_ON_INVALID=1

if ! test -x "$CERTTOOL"; then
	exit 77
fi

. "${srcdir}/scripts/common.sh"

testdir=`create_testdir min-rsa-size`

cat <<EOF > "$testdir/server.tmpl"
organization = GnuTLS test server
cn = test.gnutls.org
tls_www_server
encryption_key
signing_key
dns_name = test.gnutls.org
EOF

unset GNUTLS_SYSTEM_PRIORITY_FILE

echo "defaults should allow 512-bit RSA keys"
"$CERTTOOL" --generate-privkey --key-type rsa --bits 512 --outfile "$testdir/rsa-512.pem" || \
    fail "" "unable to generate 512-bit RSA key without min-rsa-size"

"$CERTTOOL" --generate-self-signed --load-privkey "$testdir/rsa-512.pem" --template "$testdir/server.tmpl" --outfile "$testdir/cert-rsa-512.pem" || \
    fail "" "unable to generate 512-bit RSA self-signed certificate without min-rsa-size"

for size in 0 512 513 520 1024; do
    echo "min-rsa-size=$size should allow 512-bit RSA keys"
    cat <<EOF > "$testdir/gnutls.config"
[overrides]
min-rsa-size=$size
EOF
    cat "$testdir/gnutls.config"

    GNUTLS_SYSTEM_PRIORITY_FILE="$testdir/gnutls.config"
    export GNUTLS_SYSTEM_PRIORITY_FILE

    "$CERTTOOL" --generate-privkey --key-type rsa --bits 512 --outfile "$testdir/rsa-512.pem" || \
	fail "" "unable to generate 512-bit RSA key with min-rsa-size=$size"

    "$CERTTOOL" --generate-self-signed --load-privkey "$testdir/rsa-512.pem" --template "$testdir/server.tmpl" --outfile "$testdir/cert-rsa-512.pem" || \
	fail "" "unable to generate 512-bit RSA self-signed certificate with min-rsa-size=$size"
done

for size in 504 511; do
    echo "min-rsa-size=$size should not allow 512-bit RSA keys"
    cat <<EOF > "$testdir/gnutls.config"
[overrides]
min-rsa-size=$size
EOF
    cat "$testdir/gnutls.config"

    GNUTLS_SYSTEM_PRIORITY_FILE="$testdir/gnutls.config"
    export GNUTLS_SYSTEM_PRIORITY_FILE

    "$CERTTOOL" --generate-privkey --key-type rsa --bits 512 && \
        fail "" "generated 512-bit RSA key with min-rsa-size=$size"

    "$CERTTOOL" --generate-self-signed --load-privkey "$testdir/rsa-512.pem" --template "$testdir/server.tmpl" --outfile "$testdir/cert-rsa-512.pem" && \
        fail "" "generated 512-bit RSA self-signed certificate with min-rsa-size=$size"
done

rm -rf "$testdir"
exit 0
