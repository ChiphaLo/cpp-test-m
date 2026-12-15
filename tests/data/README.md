# Test data

`sign_vectors.json` was generated with the upstream Go implementation
(github.com/AirportR/miaospeed @ 73799a5): the `interfaces` request structs
were compiled together with json-iterator v1.1.12 and `SignRequest`'s
payload construction, and every case records the request text, the exact
payload bytes json-iterator produced and the resulting signature. The C++
port must reproduce both byte for byte.
