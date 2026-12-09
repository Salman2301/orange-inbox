// Runs before hydration (Next's instrumentation-client hook), so the fetch
// wrapper is in place before the router or any component makes a request.
import { installAccessGuard } from "@/lib/access-session";

try {
  installAccessGuard();
} catch (e) {
  // Never let session plumbing stop the app from loading.
  console.warn("access guard not installed", e);
}
