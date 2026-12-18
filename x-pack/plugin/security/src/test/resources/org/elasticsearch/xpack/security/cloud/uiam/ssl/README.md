# About these files

These certificates and keys can be safely recreated at any time with the commands below:

```
elasticsearch-certutil ca \
    --out ${PWD}/ca.p12 \
    --pass "ca-password" \
    --ca-dn "CN=Test CA,OU=serverless,DC=elastic,DC=co" \
    --days=5000 \
    --keysize 4096 ;

elasticsearch-certutil cert \
    --out ${PWD}/server.p12 \
    --pass "" \
    --ca ${PWD}/ca.p12 \
    --ca-pass "ca-password" \
    --days=5000 \
    --keysize 4096 \
    --name="CN=http server,OU=serverless,DC=elastic,DC=co" \
    --dns "localhost" \
    --ip "127.0.0.1" ;

openssl pkcs12 -info -in ./ca.p12 -out ./ca.crt -nodes -nokeys --passin "pass:ca-password" ;
```

The client certificates used by the mutual TLS tests are signed by the same CA (`ca.key` is extracted from `ca.p12`
with `openssl pkcs12 -nodes -nocerts`), and `untrusted-client` is self signed so that no trusted CA vouches for it:

```
openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt -out client.key ;
openssl req -new -key client.key -subj "/CN=uiam client,OU=serverless,DC=elastic,DC=co" -out client.csr ;
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > client.ext ;
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 5000 -sha256 -extfile client.ext -out client.crt ;

openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt -out untrusted-client.key ;
openssl req -x509 -new -key untrusted-client.key -sha256 -days 5000 \
    -subj "/CN=untrusted client,OU=serverless,DC=elastic,DC=co" -out untrusted-client.crt ;
```
