<#-- The sign-in flow's last page (contract §8.1 "Let through"): shown once after a real
     interactive sign-in. The form posts to the required action with nothing in it; Keycloak
     then goes on exactly as without this page (next required action, or the redirect with
     the code). js/portcullis-let-through.js posts it after the gate's rise (at once with
     reduced motion); without scripts the <noscript> Continue button does. The host relies on
     FreeMarker's HTML auto-escaping, never unescaped. -->
<#import "template.ftl" as layout>
<#import "portcullis-banner.ftl" as pcb>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("portcullisLetThroughTitle")}
    <#elseif section = "form">
        <#if !(portcullisBannerShown!false)><@pcb.banner/></#if>
        <div id="portcullis-let-through" class="portcullis-let-through">
            <p id="portcullis-let-through-text" class="pc-let portcullis-let-through-text"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg><span><#if portcullisLetThrough.host??>${msg("portcullisLetThroughHost", portcullisLetThrough.host)}<#else>${msg("portcullisLetThroughApp")}</#if></span></p>
            <form id="portcullis-let-through-form" action="${url.loginAction}" method="post">
                <noscript><div class="pc-actions"><input id="portcullis-let-through-continue" class="${(properties.kcButtonPrimaryClass)!""}" type="submit" value="${msg("portcullisLetThroughContinue")}"/></div></noscript>
            </form>
        </div>
        <script src="${url.resourcesPath}/js/portcullis-let-through.js"></script>
    </#if>
</@layout.registrationLayout>
