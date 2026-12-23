<#-- The impersonation banner (contract §8.1, D43): the theme's template.ftl shows it at the top of
     every page; an extension page shows it in its form only when the layout didn't. -->
<#macro banner>
  <#if impersonation??>
    <div id="portcullis-impersonation-banner" class="pc-imp portcullis-banner" role="alert">
      <svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0"/><circle cx="12" cy="12" r="3"/></svg>
      <span class="sp">${msg("portcullisImpersonationBanner", impersonation.person, impersonation.admin, impersonation.reason, impersonation.minutesLeft?c)}</span>
      <#if impersonation.stopUrl??><a id="portcullis-impersonation-stop-banner" class="pc-btn pc-btn--sm" href="${impersonation.stopUrl}">${msg("portcullisImpersonationStop")}</a></#if>
    </div>
  </#if>
</#macro>
