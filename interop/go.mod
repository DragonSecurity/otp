module github.com/DragonSecurity/otp/interop

go 1.25.14

replace github.com/DragonSecurity/otp => ../

require (
	github.com/DragonSecurity/otp v0.0.0-00010101000000-000000000000
	github.com/gokyle/twofactor v1.0.1
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	rsc.io/qr v0.2.0 // indirect
)
