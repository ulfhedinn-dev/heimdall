package main

import (
	"fmt"
	"os"

	"example.com/fixture/gen"
	"example.com/fixture/inl"
	"example.com/fixture/q"
)

type viaer interface{ ViaIface() int }

func main() {
	s := &inl.Server{}
	f := s.Next // method value
	var v viaer = s
	l := &gen.List[struct{ X q.T }]{}
	l.Push(struct{ X q.T }{})
	m := gen.Map([]*q.T{{N: 1}}, func(x *q.T) *q.T { x.N++; return x })
	fmt.Println(l.Len(), len(m), inl.Tiny(len(os.Args)), f(), v.ViaIface())
}
