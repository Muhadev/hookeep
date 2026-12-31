// Package reason has the errors whose text hookeep may log.
package reason

// Fixed is a constant error text, so it is safe to log. Never convert a variable to
// it.
type Fixed string

func (f Fixed) Error() string { return string(f) }
