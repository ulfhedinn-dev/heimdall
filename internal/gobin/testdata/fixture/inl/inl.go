// Package inl holds tiny functions that the compiler inlines.
package inl

// Tiny is inlined into its caller.
func Tiny(x int) int { return x*3 + 1 }

// Server has a method used through a method value.
type Server struct{ n int }

// Next is small enough to be inlined.
func (s *Server) Next() int { s.n++; return s.n }

// Never is not referenced by anything.
func Never() string { return "never" }

// ViaIface is only reachable through an interface.
func (s *Server) ViaIface() int { s.n += 7; return s.n }
