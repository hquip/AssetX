Historical URL and response integration

The native Ghost sources adapt URLFinder's multi-provider discovery, OTX has_next pagination and urlscan search_after cursor workflow, and waymore's archived-response processing and resumable-cache workflow. The Common Crawl implementation adds full collection/page traversal and WARC byte-range retrieval to Ghost's existing source. The existing Wayback source remains enabled.

References:
- https://github.com/projectdiscovery/urlfinder (MIT, license in urlfinder/LICENSE.md)
- https://github.com/xnl-h4ck3r/waymore (MIT, license in waymore/LICENSE)

Implemented as Go modules in Ghost, with no dependency on installing Python waymore or running duplicate command-line enumerations. Upstream service credentials, limits and availability apply independently. Free provider queries do not authorize paid API purchases.
