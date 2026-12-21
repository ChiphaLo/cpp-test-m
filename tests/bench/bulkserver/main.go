// Download target for the benchmarks: GET /download streams zeros
// (Content-Length 64 GiB, so a timed download never runs out), anything
// else answers 204 like a connectivity probe.
//
//	bulkserver -listen 127.0.0.1:PORT
package main

import (
	"flag"
	"log"
	"net/http"
	"strconv"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on")
	flag.Parse()
	buf := make([]byte, 256*1024)
	const total = int64(64) << 30
	http.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
		w.Header().Set("Content-Type", "application/octet-stream")
		for sent := int64(0); sent < total; sent += int64(len(buf)) {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	log.Fatal(http.ListenAndServe(*listen, nil))
}
