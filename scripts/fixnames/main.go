// Command fixnames prints the package files the distro release must ship:
// every Fix in pkgcheck.Broken, one per line.
package main

import (
	"fmt"

	"github.com/sleek-inc/lxc-ui-distro/internal/pkgcheck"
)

func main() {
	for _, b := range pkgcheck.Broken {
		if b.Fix != "" {
			fmt.Println(b.Fix)
		}
	}
}
