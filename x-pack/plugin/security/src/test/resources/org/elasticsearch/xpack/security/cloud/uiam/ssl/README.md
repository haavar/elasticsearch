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
