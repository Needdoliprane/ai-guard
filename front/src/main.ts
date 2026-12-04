import "./style.css";
import { el, button, icon } from "./dom.ts";
import { HumanDashboard } from "./human-view.ts";
import { HumanApiError } from "./human-api.ts";
import { translateControlMessage } from "./human-messages.ts";
import { HumanContractError } from "./human-model.ts";
import { OidcSession, OidcSessionError } from "./oidc-session.ts";
import { FRONTEND_IDENTITY } from "./frontend-version.ts";
import { buildIdentityFooter } from "./build-identity-view.ts";

const root = document.querySelector<HTMLDivElement>("#app")!;
let humanSession: HumanDashboard | null = null;
let oidcSession: OidcSession | null = null;
let authenticationView = 0;
let dark = matchMedia("(prefers-color-scheme: dark)").matches;
document.documentElement.dataset.theme = dark ? "dark" : "light";

function themeButton(): HTMLButtonElement {
  const node = button(
    "",
    "icon-button",
    () => {
      dark = !dark;
      document.documentElement.dataset.theme = dark ? "dark" : "light";
      node.replaceChildren(icon(dark ? "sun" : "moon"));
      node.setAttribute(
        "aria-label",
        dark ? "Activer le thème clair" : "Activer le thème sombre",
      );
    },
    dark ? "sun" : "moon",
  );
  node.setAttribute(
    "aria-label",
    dark ? "Activer le thème clair" : "Activer le thème sombre",
  );
  return node;
}

function brand(): HTMLElement {
  const mark = el("div", "brand",
    el("strong", "brand-signature", "OVPT"),
    el("span", "brand-product", el("strong", "brand-wordmark", "ai-guard"),
      el("span", "brand-caption", "CONTRÔLE NOMINATIF")));
  mark.setAttribute("role", "img");
  mark.setAttribute("aria-label", "OVPT · ai-guard · Contrôle nominatif");
  return el("div", "brand-identity", mark, el("span", "brand-version", `Version ${FRONTEND_IDENTITY.version}`));
}

function footerBrand(): HTMLElement {
  const mark = el("span", "footer-brand", el("strong", "footer-signature", "OVPT"),
    el("span", "footer-product", "ai-guard"));
  mark.setAttribute("role", "img");
  mark.setAttribute("aria-label", "OVPT · ai-guard");
  return mark;
}

function labelValue(label: string, value: string): HTMLElement {
  return el(
    "div",
    "key-value",
    el("dt", "", label),
    el("dd", "", value),
  );
}

function errorMessage(error: unknown): string {
  if (error instanceof HumanApiError) return translateControlMessage(error.message, error.code);
  return error instanceof HumanContractError || error instanceof OidcSessionError
    ? error.message
    : "Connexion au contrôle impossible. Vérifiez le service puis réessayez.";
}

function login(message = "", tone: "error" | "info" = "error") {
  const currentAuthenticationView = ++authenticationView;
  document.title = "Connexion · ai-guard";
  const token = el("input", "text-input");
  token.id = "human-token";
  token.type = "password";
  token.required = true;
  token.autocomplete = "off";
  token.spellcheck = false;
  token.setAttribute("aria-describedby", "token-help");
  const error = el("div", tone === "info" ? "login-status" : "login-error", message);
  error.setAttribute("role", tone === "info" ? "status" : "alert");
  error.hidden = !message;
  const authStatus = el("p", "login-status");
  authStatus.setAttribute("role", "status");
  authStatus.setAttribute("aria-live", "polite");
  authStatus.hidden = true;
  const submit = el(
    "button",
    "button button-primary login-submit",
    "Ouvrir mon espace",
    icon("arrow"),
  );
  submit.type = "submit";
  const label = el("label", "field-label", "Credential personnel local");
  label.htmlFor = token.id;
  const help = el(
    "p",
    "field-help",
    "Utilisez le credential nominatif préparé par l’opérateur. Le contrôle établit votre identité et vos accès.",
  );
  help.id = "token-help";
  const form = el("form", "login-form", label, token, help, error, authStatus, submit);

  const sso = el("div", "login-note");
  sso.setAttribute("aria-live", "polite");
  const ssoStatus = el("p", "muted");
  const inspectSso = async (retry?: HTMLButtonElement) => {
    if (retry?.getAttribute("aria-disabled") === "true") return;
    if (retry) retry.setAttribute("aria-disabled", "true");
    else sso.replaceChildren(ssoStatus);
    ssoStatus.textContent = "Vérification de la connexion SSO…";
    const candidate = new OidcSession();
    try {
      const status = await candidate.status();
      if (currentAuthenticationView !== authenticationView) { candidate.close(); return; }
      const restoreFocus = retry === document.activeElement;
      if (!status.enabled) {
        ssoStatus.textContent = "SSO non activé sur ce contrôle.";
        sso.replaceChildren(ssoStatus);
        candidate.close();
        if (restoreFocus) token.focus();
        return;
      }
      const connect = button(`Se connecter avec ${status.provider_label}`, "button button-secondary", async () => {
        connect.disabled = true;
        connect.setAttribute("aria-busy", "true");
        sso.setAttribute("aria-busy", "true");
        connect.textContent = "Connexion au fournisseur…";
        authStatus.textContent = "Connexion au fournisseur…";
        authStatus.hidden = false;
        try { window.location.assign(await candidate.start()); }
        catch (cause) {
          if (currentAuthenticationView === authenticationView) {
            authStatus.hidden = true;
            authStatus.textContent = "";
            error.className = "login-error";
            error.setAttribute("role", "alert");
            error.textContent = errorMessage(cause);
            error.hidden = false;
            connect.disabled = false;
            connect.removeAttribute("aria-busy");
            sso.removeAttribute("aria-busy");
            connect.textContent = "Réessayer la connexion SSO";
          }
        }
      });
      sso.replaceChildren(connect, el("p", "field-help", `Source\u00a0: ${status.issuer}. Les permissions restent établies par le contrôle.`));
      if (restoreFocus) connect.focus();
    } catch {
      if (currentAuthenticationView !== authenticationView) return;
      candidate.close();
      ssoStatus.textContent = "État SSO indisponible.";
      if (retry) retry.removeAttribute("aria-disabled");
      else {
        const retryButton = button("Réessayer", "button button-secondary", () => { void inspectSso(retryButton); });
        sso.append(retryButton);
      }
    }
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = token.value.trim();
    if (!value) return;
    form.setAttribute("aria-busy", "true");
    submit.setAttribute("aria-busy", "true");
    submit.setAttribute("aria-disabled", "true");
    submit.disabled = true;
    submit.textContent = "Connexion…";
    authStatus.textContent = "Connexion…";
    authStatus.hidden = false;
    error.hidden = true;
    token.value = "";
    const candidate = new HumanDashboard(root, value, { brand, themeButton }, (notice, noticeTone) => {
      if (humanSession !== candidate) return;
      humanSession = null;
      login(notice, noticeTone ?? "error");
    });
    humanSession = candidate;
    try { await candidate.start(); }
    catch (cause) {
      if (humanSession !== candidate) return;
      candidate.close();
      humanSession = null;
      login(errorMessage(cause));
    }
  });

  root.replaceChildren(
    el(
      "div",
      "login-page",
      el("header", "login-header", brand(), themeButton()),
      el(
        "main",
        "login-content",
        el(
          "section",
          "login-story",
          el("p", "eyebrow", "01 / ACCÈS AU CONTRÔLE"),
          el("h1", "", "Comprendre chaque action.", el("span", "title-secondary", " Garder la trace.")),
        ),
        el(
          "section",
          "login-card",
          el("p", "eyebrow", "ACCÈS NOMINATIF"),
          el("h2", "sr-only", "Accéder au contrôle"),
          form,
          sso,
          el(
            "p",
            "muted",
            "Authentifiez-vous auprès du contrôle pour ouvrir votre espace personnel ou d’administration.",
          ),
          el(
            "div",
            "login-note",
            icon("shield"),
            el(
              "p",
              "",
              "Le credential reste en mémoire le temps de cette session. Une actualisation de la page vous déconnecte.",
            ),
          ),
        ),
        el("p", "login-lead",
          "Supervisez les sessions, brokers, workers, décisions et journaux d’audit de votre périmètre autorisé."),
        el("dl", "login-facts",
          labelValue("Identité", "Le credential nominatif ou la connexion SSO établit vos contextes autorisés."),
          labelValue("Périmètre", "Droits vérifiés côté serveur pour chaque lecture, préparation, lancement et consigne."),
          labelValue("Preuves", "Les données observées, déclarées et inconnues restent distinctes.")),
      ),
      el(
        "footer",
        "login-footer",
        footerBrand(),
        el("span", "footer-motto", "Omnia Vincit Progressus Technologicus"),
        el("span", "", "Source : contrôle · Accès nominatif authentifié"),
      ),
    ),
  );
  if (message) token.focus();
  void inspectSso();
}

function browserOidcSession(): OidcSession {
  let session: OidcSession;
  session = new OidcSession(fetch, {
    onChange: () => { if (oidcSession === session) void mountOidc(session); },
    onClose: (message) => {
      if (oidcSession !== session) return;
      oidcSession = null; humanSession?.close(); humanSession = null; login(message);
    },
  });
  return session;
}

async function mountOidc(session: OidcSession): Promise<void> {
  const token = session.accessToken; if (!token || oidcSession !== session) return;
  // A token rotation replaces the dashboard. Hand over at most the open view and its typed filters;
  // the successor reads the identity and asks for confirmation before any data read.
  const resume = humanSession?.continuity() ?? null;
  ++authenticationView; humanSession?.close();
  const candidate = new HumanDashboard(root, token, { brand, themeButton }, () => {
    if (humanSession !== candidate || oidcSession !== session) return;
    candidate.close(); humanSession = null;
    const pending = session.logout(); const closedView = authenticationView;
    void pending.then((result) => {
      if (authenticationView !== closedView) return;
      const provider = result.provider_logout === "accepted" ? "Fermeture auprès du fournisseur acceptée." :
        result.provider_logout === "unavailable" ? "Fournisseur indisponible : sa session peut rester ouverte." :
        result.provider_logout === "failed" ? "Fermeture auprès du fournisseur refusée : sa session peut rester ouverte." :
        "Fermeture auprès du fournisseur non confirmée ; sa session peut rester ouverte.";
      const clean = result.provider_logout === "accepted" && result.audit === "recorded";
      login(`Session locale fermée. ${provider}${result.audit === "unavailable" ? " Audit de fermeture indisponible." : ""}`, clean ? "info" : "error");
    }).catch(() => {
      if (authenticationView === closedView) login("Session locale fermée. Fournisseur et audit de fermeture non confirmés.", "error");
    });
  }, resume);
  humanSession = candidate;
  try { await candidate.start(); }
  catch (cause) {
    if (humanSession !== candidate || oidcSession !== session) return;
    candidate.close(); humanSession = null; session.close(errorMessage(cause));
  }
}

const buildFooter = buildIdentityFooter(FRONTEND_IDENTITY);
root.after(buildFooter.node);
window.addEventListener("beforeunload", () => { buildFooter.close(); humanSession?.close(); oidcSession?.close(); });
if (window.location.pathname === "/auth/oidc/complete") {
  window.history.replaceState(null, "", "/auth/oidc/complete");
  login("Vérification de la connexion SSO…");
  const session = browserOidcSession(); oidcSession = session;
  void session.redeem().then(() => window.history.replaceState(null, "", "/")).catch((error) => {
    if (oidcSession === session) { oidcSession = null; login(errorMessage(error)); }
  });
} else login();
