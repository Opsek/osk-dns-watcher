package main

import (
	"context"
	"fmt"
	"os"

	"osk/internal/httpclient"
	"osk/internal/observe"
)

func main() {
	fmt.Println(os.LookupEnv("HOME"))
	fmt.Println(httpclient.Addrs(context.Background()))
	fmt.Println(observe.Server())
}
