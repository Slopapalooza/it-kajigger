import { Route } from "react-router";
import NetBoxAdmin from "./Admin";
import NetBoxIndex from "./Index";
import ObjectDetail from "./ObjectDetail";
import ObjectList from "./ObjectList";
import { Guarded } from "./states";

/** Routes for this area, mounted both at "/" (all clients) and "/c/:clientId" (one client). Paths are relative. */
export function netboxRoutes() {
  return (
    <>
      <Route path="netbox" element={<Guarded><NetBoxIndex /></Guarded>} />
      <Route path="netbox/:app/:model" element={<Guarded><ObjectList /></Guarded>} />
      <Route path="netbox/:app/:model/:nbid" element={<Guarded><ObjectDetail /></Guarded>} />
      <Route path="admin/netbox" element={<Guarded><NetBoxAdmin /></Guarded>} />
    </>
  );
}
