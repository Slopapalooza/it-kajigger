import { Route } from "react-router";
import { msp } from "@/components/MspOnly";
import Account from "./Account";
import AgentUpdates from "./admin/AgentUpdates";
import ApiKeys from "./admin/ApiKeys";
import Audit from "./admin/Audit";
import ChocoCatalog from "./admin/ChocoCatalog";
import CodeSigning from "./admin/CodeSigning";
import Installers from "./admin/Installers";
import Notifications from "./admin/Notifications";
import PolicyTemplates from "./admin/PolicyTemplates";
import { EmailTemplateEditor, EmailTemplatesList } from "./admin/EmailTemplates";
import RemoteAccess from "./admin/RemoteAccess";
import Settings from "./admin/Settings";
import Users from "./admin/Users";
import Roles from "./admin/Roles";
import SSO from "./admin/SSO";
import TicketEmail from "./admin/TicketEmail";
import SLAs from "./admin/SLAs";
import ClientPortal from "./admin/ClientPortal";
import Accounting from "./admin/Accounting";
import Updates from "./admin/Updates";
import ServerBackups from "./admin/ServerBackups";
import Https from "./admin/Https";
import ServerHealth from "./admin/ServerHealth";
import ClientSettings from "./ClientSettings";
import ConfigurationNew from "./configurations/ConfigurationNew";
import ConfigurationPage from "./configurations/ConfigurationPage";
import Configurations from "./configurations/Configurations";
import CustomFields from "./CustomFields";
import FileLibrary from "./library/FileLibrary";
import FilePage from "./library/FilePage";
import Policies from "./Policies";
import PolicyEditor from "./policy/PolicyEditor";
import ScriptEditor from "./ScriptEditor";
import Scripts from "./Scripts";
import Tasks from "./Tasks";
import { WorkTypesPage } from "@/pages/psa/time";

/** Routes for this area, mounted both at "/" (all clients) and "/c/:clientId" (one client). Paths are relative. */
export function automationRoutes() {
  return (
    <>
      <Route path="scripts" element={<Scripts />} />
      <Route path="scripts/new" element={<ScriptEditor />} />
      <Route path="scripts/:id" element={<ScriptEditor />} />
      <Route path="file-library" element={<FileLibrary />} />
      <Route path="file-library/:id" element={<FilePage />} />
      <Route path="configurations" element={<Configurations />} />
      <Route path="configurations/new" element={<ConfigurationNew />} />
      <Route path="configurations/:id" element={<ConfigurationPage />} />
      <Route path="policies" element={<Policies />} />
      <Route path="policies/:id" element={<PolicyEditor />} />
      <Route path="tasks" element={<Tasks />} />
      <Route path="custom-fields" element={<CustomFields />} />
      <Route path="admin/installers" element={<Installers />} />
      <Route path="admin/agent-updates" element={<AgentUpdates />} />
      <Route path="admin/users" element={<Users />} />
      <Route path="admin/roles" element={<Roles />} />
      <Route path="admin/sso" element={<SSO />} />
      <Route path="admin/api-keys" element={<ApiKeys />} />
      <Route path="admin/packages" element={<ChocoCatalog />} />
      <Route path="admin/policy-templates" element={<PolicyTemplates />} />
      <Route path="admin/ticket-email" element={<TicketEmail />} />
      <Route path="admin/email-templates" element={<EmailTemplatesList />} />
      <Route path="admin/email-templates/:key" element={<EmailTemplateEditor />} />
      <Route path="admin/sla" element={<SLAs />} />
      <Route path="admin/portal" element={<ClientPortal />} />
      <Route path="admin/accounting" element={msp(<Accounting />)} />
      <Route path="admin/work-types" element={<WorkTypesPage />} />
      <Route path="admin/notifications" element={<Notifications />} />
      <Route path="admin/remote-access" element={<RemoteAccess />} />
      <Route path="admin/code-signing" element={<CodeSigning />} />
      <Route path="admin/settings" element={<Settings />} />
      <Route path="admin/server-health" element={<ServerHealth />} />
      <Route path="admin/https" element={<Https />} />
      <Route path="admin/updates" element={<Updates />} />
      <Route path="admin/server-backups" element={<ServerBackups />} />
      <Route path="admin/audit" element={<Audit />} />
      <Route path="account" element={<Account />} />
      <Route path="settings" element={<ClientSettings />} />
    </>
  );
}
