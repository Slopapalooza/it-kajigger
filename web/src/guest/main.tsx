import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./guest.css";
import GuestPage from "./GuestPage";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <GuestPage />
  </StrictMode>,
);
