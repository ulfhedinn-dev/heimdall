package main

import (
	"fmt"
	"os"

	"example.com/fixture/inl"
)

type viaer interface{ ViaIface() int }

func main() {
	s := &inl.Server{}
	f := s.Next // method value
	var v viaer = s
	fmt.Println(inl.Tiny(len(os.Args)), f(), v.ViaIface())
}
