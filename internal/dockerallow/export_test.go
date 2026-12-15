package dockerallow

// ResetCompiled is a test-only hook. Profiles compile once at init into the
// Profile value; this recompiles the three ADR profiles so tests can recover
// after mutating Rules (which production code must not do).
func ResetCompiled() {
	mustCompileProfile(&Agent)
	mustCompileProfile(&Inventory)
	mustCompileProfile(&Deploy)
}
