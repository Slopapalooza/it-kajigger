import { Route } from "react-router";
import { msp } from "@/components/MspOnly";
import Certificates from "./Certificates";
import ClientExport from "./ClientExport";
import Contacts from "./Contacts";
import Credentials from "./Credentials";
import DocumentPage, { NewDocument } from "./Document";
import Documents from "./Documents";
import Domains from "./Domains";
import Files from "./Files";
import Licenses from "./Licenses";
import TicketPage from "./Ticket";
import Tickets from "./Tickets";
import Vendors from "./Vendors";
import { TimesheetPage } from "./time";
import { ProjectPage, ProjectsPage } from "./Projects";
import CannedRepliesPage from "./canned/CannedReplies";

/** Routes for this area, mounted both at "/" (all clients) and "/c/:clientId" (one client). Paths are relative. */
export function psaRoutes() {
  return (
    <>
      <Route path="tickets" element={<Tickets />} />
      <Route path="time" element={<TimesheetPage />} />
      <Route path="projects" element={<ProjectsPage />} />
      <Route path="projects/:id" element={<ProjectPage />} />
      <Route path="tickets/:id" element={<TicketPage />} />
      <Route path="contacts" element={<Contacts />} />
      <Route path="vendors" element={<Vendors />} />
      <Route path="admin/vendors" element={<Vendors mode="msp" />} />
      <Route path="admin/canned-replies" element={<CannedRepliesPage />} />
      <Route path="documents" element={<Documents />} />
      <Route path="documents/new" element={<NewDocument />} />
      <Route path="documents/:id" element={<DocumentPage />} />
      <Route path="credentials" element={<Credentials />} />
      <Route path="domains" element={<Domains />} />
      <Route path="certificates" element={<Certificates />} />
      <Route path="licenses" element={<Licenses />} />
      <Route path="files" element={<Files />} />
      <Route path="client-export" element={msp(<ClientExport />)} />
    </>
  );
}
