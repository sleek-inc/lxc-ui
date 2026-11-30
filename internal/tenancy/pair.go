package tenancy

import "crypto/tls"

func loadPair(crt, key string) (tls.Certificate, error) { return tls.LoadX509KeyPair(crt, key) }
