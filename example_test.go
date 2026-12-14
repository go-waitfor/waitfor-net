package waitnet_test

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"time"

	waitnet "github.com/go-waitfor/waitfor-net"
	"github.com/go-waitfor/waitfor/v2"
)

func ExampleUse() {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	runner, err := waitfor.New(waitnet.Use())
	if err != nil {
		panic(err)
	}
	err = runner.Test(context.Background(), []string{"tcp://" + ln.Addr().String()},
		waitfor.WithAttempts(3), waitfor.WithMaxElapsedTime(5*time.Second))
	fmt.Println(err == nil)
	// Output: true
}

func ExampleNew() {
	u, err := url.Parse("tls://127.0.0.1:8443?server_name=api.internal&timeout=2s")
	if err != nil {
		panic(err)
	}
	resource, err := waitnet.New(u)
	if err != nil {
		panic(err)
	}
	if err := resource.Test(context.Background()); err != nil {
		fmt.Println(err)
	}
}
