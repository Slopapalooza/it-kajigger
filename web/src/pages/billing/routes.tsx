import { Navigate, Route } from "react-router";
import { msp } from "@/components/MspOnly";
import InvoicePage from "./Invoice";
import Invoices from "./Invoices";
import Payments from "./Payments";
import Products from "./Products";
import PurchasePage from "./Purchase";
import Purchases from "./Purchases";
import RecurringInvoices from "./Recurring";
import Agreements from "./Agreements";
import BillingSettings, { PayablesSettingsRoute as PayablesSettings } from "./Settings";
import Unbilled from "./Unbilled";
import { QuotePage, Quotes } from "./Quotes";

/** Routes for the billing area (msp(...): only in MSP mode; purchasing works in both), mounted both at "/" (all clients) and "/c/:clientId" (one client). Paths are relative. */
export function billingRoutes() {
  return (
    <>
      <Route path="invoices" element={msp(<Invoices />)} />
      <Route path="invoices/new" element={msp(<InvoicePage />)} />
      <Route path="invoices/:id" element={msp(<InvoicePage />)} />
      <Route path="recurring-invoices" element={msp(<RecurringInvoices />)} />
      <Route path="agreements" element={msp(<Agreements />)} />
      <Route path="quotes" element={msp(<Quotes />)} />
      <Route path="quotes/:id" element={msp(<QuotePage />)} />
      <Route path="unbilled" element={msp(<Unbilled />)} />
      <Route path="purchases" element={<Purchases />} />
      <Route path="purchases/new" element={<PurchasePage />} />
      <Route path="purchases/:id" element={<PurchasePage />} />
      <Route path="payments" element={msp(<Payments />)} />
      <Route path="products" element={msp(<Products />)} />
      <Route path="admin/billing" element={<Navigate to="receivables" replace />} />
      <Route path="admin/billing/receivables" element={msp(<BillingSettings />)} />
      <Route path="admin/billing/payables" element={<PayablesSettings />} />
    </>
  );
}
