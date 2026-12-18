module github.com/tinfoil-factory/netfoil

go 1.26.0

toolchain go1.27.5

godebug (
	// This is required to avoid the associated SYS_PRCTL call for systems where CONFIG_ANON_VMA_NAME is set
	decoratemappings=0
	multipathtcp=0
	tlsauth=no256ecc
	tlskex=no256ecc
)

require (
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)
