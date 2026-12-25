// Package gen has generic code instantiated with another package's types.
package gen

// List is a generic container.
type List[T any] struct{ items []T }

// Push appends an item.
func (l *List[T]) Push(x T) { l.items = append(l.items, x) }

// Len returns the number of items.
func (l *List[T]) Len() int { return len(l.items) }

// Map applies f to each item.
func Map[T any](in []T, f func(T) T) []T {
	out := make([]T, 0, len(in))
	for _, x := range in {
		out = append(out, f(x))
	}
	return out
}
