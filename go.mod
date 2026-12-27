module github.com/xchacha20-poly1305/sing-shadowquic

go 1.26.0

replace github.com/sagernet/quic-go => github.com/xchacha20-poly1305/quic-go-jls v0.66.0-sing-box-mod.1.0.20261229071427-76eff75f11be

require (
	github.com/metacubex/utls v1.9.0-alpha.1
	github.com/sagernet/quic-go v0.66.0-sing-box-mod.1.0.20261130042949-65dfae751cb1
	github.com/sagernet/sing v0.9.7-0.20261228055619-d56611d3a94d
	github.com/sagernet/sing-quic v0.7.2-0.20261228055929-c0505a53b223
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/exp v0.0.0-20250911091902-df9299821621 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)
