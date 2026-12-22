import Testing
import Foundation
@testable import MacGatewayCore

@Suite("Issue #24 route reorder model")
struct RouteReorderModelTests {
    @Test("moving routes uses explicit destination indexes")
    func moveRouteIndexes() {
        let routes = ["/*", "/api/*", "/api/v1/*", "/other/*"].map {
            Route(pathPrefix: $0, upstreams: [Upstream(dial: "127.0.0.1:8000")])
        }
        #expect(Route.movedRoute(from: 0, to: 1, in: routes).map(\.pathPrefix) == ["/api/*", "/*", "/api/v1/*", "/other/*"])
        #expect(Route.movedRoute(from: 2, to: 0, in: routes).map(\.pathPrefix) == ["/api/v1/*", "/*", "/api/*", "/other/*"])
        #expect(Route.movedRoute(from: 3, to: 2, in: routes).map(\.pathPrefix) == ["/*", "/api/*", "/other/*", "/api/v1/*"])
        #expect(Route.movedRoute(from: -1, to: 2, in: routes).map(\.pathPrefix) == routes.map(\.pathPrefix))
    }
}
