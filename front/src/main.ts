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
  return el("div", "brand-identity", mark);
}

function footerBrand(): HTMLElement {
  const mark = el("span", "footer-brand", el("strong", "footer-signature", "OVPT"),
    el("span", "footer-product", "ai-guard"));
  mark.setAttribute("role", "img");
  mark.setAttribute("aria-label", "OVPT · ai-guard");
  return mark;
}

function errorMessage(error: unknown): string {
  if (error instanceof HumanApiError) return translateControlMessage(error.message, error.code);
  return error instanceof HumanContractError || error instanceof OidcSessionError
    ? error.message
    : "Connexion au contrôle impossible. Vérifiez le service puis réessayez.";
}

function login(message = "", tone: "error" | "info" = "error", returnToSso = false) {
  const currentAuthenticationView = ++authenticationView;
  document.title = "Connexion · ai-guard";
  const token = el("input", "text-input");
  token.id = "human-token";
  token.type = "password";
  token.required = true;
  token.autocomplete = "off";
  token.spellcheck = false;
  token.setAttribute("aria-describedby", "token-help");
  let tokenVisible = false;
  const toggleToken = el("button", "token-toggle", icon("eye"));
  toggleToken.type = "button";
  toggleToken.setAttribute("aria-label", "Afficher le jeton");
  toggleToken.setAttribute("aria-pressed", "false");
  toggleToken.addEventListener("click", () => {
    tokenVisible = !tokenVisible;
    token.type = tokenVisible ? "text" : "password";
    toggleToken.replaceChildren(icon(tokenVisible ? "eyeOff" : "eye"));
    toggleToken.setAttribute("aria-label", tokenVisible ? "Masquer le jeton" : "Afficher le jeton");
    toggleToken.setAttribute("aria-pressed", String(tokenVisible));
  });
  const tokenField = el("div", "token-input-wrap", token, toggleToken);
  const error = el("div", tone === "info" ? "login-status" : "login-error", message);
  error.setAttribute("role", tone === "info" ? "status" : "alert");
  error.tabIndex = -1;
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
  const label = el("label", "field-label", "Jeton d’accès personnel");
  label.htmlFor = token.id;
  const help = el(
    "p",
    "field-help",
    "Saisissez le jeton local remis par votre opérateur.",
  );
  help.id = "token-help";
  const form = el("form", "login-form", label, tokenField, help, error, authStatus, submit);

  const methods = el("div", "login-methods", form);
  const sso = el("div", "login-note");
  sso.hidden = true;
  methods.append(sso);
  sso.setAttribute("aria-live", "polite");
  const ssoStatus = el("p", "muted");
  const divider = el("div", "login-divider", el("span", "", "ou"));
  divider.setAttribute("aria-hidden", "true");
  const inspectSso = async (retry?: HTMLButtonElement) => {
    if (retry?.getAttribute("aria-disabled") === "true") return;
    if (retry) retry.setAttribute("aria-disabled", "true");
    else sso.replaceChildren(ssoStatus);
    ssoStatus.textContent = "Vérification SSO…";
    const candidate = new OidcSession();
    try {
      const status = await candidate.status();
      if (currentAuthenticationView !== authenticationView) { candidate.close(); return; }
      const restoreFocus = retry === document.activeElement || (returnToSso && document.activeElement === error);
      if (!status.enabled) {
        sso.hidden = true;
        sso.replaceChildren();
        divider.remove();
        candidate.close();
        if (restoreFocus) token.focus();
        return;
      }
      const connect = button(`Se connecter avec ${status.provider_label}`, "button button-primary login-sso-connect", async () => {
        if (submit.disabled) return;
        submit.disabled = true;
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
            submit.disabled = false;
            connect.disabled = false;
            connect.removeAttribute("aria-busy");
            sso.removeAttribute("aria-busy");
            connect.textContent = "Réessayer la connexion SSO";
          }
        }
      });
      sso.hidden = false;
      sso.className = "login-sso";
      methods.insertBefore(sso, form);
      methods.insertBefore(divider, form);
      submit.classList.replace("button-primary", "button-secondary");
      sso.replaceChildren(el("h3", "", "Compte d’organisation"), connect,
        el("p", "field-help", `Fournisseur · ${status.issuer}`));
      if (restoreFocus) connect.focus();
    } catch {
      if (currentAuthenticationView !== authenticationView) return;
      candidate.close();
      sso.hidden = false;
      ssoStatus.textContent = "État SSO indisponible.";
      if (retry) retry.removeAttribute("aria-disabled");
      else {
        const retryButton = button("Réessayer", "button button-secondary", () => { void inspectSso(retryButton); });
        sso.replaceChildren(ssoStatus, retryButton);
      }
    }
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const value = token.value.trim();
    if (!value || submit.disabled) return;
    form.setAttribute("aria-busy", "true");
    submit.setAttribute("aria-busy", "true");
    submit.setAttribute("aria-disabled", "true");
    submit.disabled = true;
    submit.textContent = "Connexion…";
    authStatus.textContent = "Connexion…";
    authStatus.hidden = false;
    error.hidden = true;
    tokenVisible = false;
    token.type = "password";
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
          el("h1", "", "Connexion"),
        ),
        el(
          "section",
          "login-card",
          el("h2", "sr-only", "Choisir un mode de connexion"),
          methods,
          el(
            "div",
            "login-note",
            icon("shield"),
            el(
              "p",
              "",
              "Jeton conservé en mémoire uniquement ; fermé au rechargement.",
            ),
          ),
        ),
        el("p", "login-lead",
          "Le contrôle vérifie vos droits et ouvre vos espaces autorisés."),
      ),
      el(
        "footer",
        "login-footer",
        footerBrand(),
        el("span", "footer-motto", "Omnia Vincit Progressus Technologicus"),
      ),
    ),
  );
  if (message) (returnToSso ? error : token).focus();
  void inspectSso();
}

function browserOidcSession(): OidcSession {
  let session: OidcSession;
  session = new OidcSession(fetch, {
    onChange: () => { if (oidcSession === session) void mountOidc(session); },
    onClose: (message) => {
      if (oidcSession !== session) return;
      const callback = window.location.pathname === "/auth/oidc/complete";
      if (callback) window.history.replaceState(null, "", "/");
      oidcSession = null; humanSession?.close(); humanSession = null;
      login(message, "error", callback);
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
  document.title = "Connexion SSO · ai-guard";
  const status = el("p", "login-status", "Vérification de la connexion SSO…");
  status.setAttribute("role", "status");
  root.replaceChildren(el("div", "login-page", el("header", "login-header", brand(), themeButton()),
    el("main", "login-content", el("section", "login-story", el("h1", "", "Connexion SSO")), status)));
  const session = browserOidcSession(); oidcSession = session;
  void session.redeem().then(() => window.history.replaceState(null, "", "/")).catch((error) => {
    if (oidcSession === session) {
      oidcSession = null;
      window.history.replaceState(null, "", "/");
      login(errorMessage(error), "error", true);
    }
  });
} else login();
