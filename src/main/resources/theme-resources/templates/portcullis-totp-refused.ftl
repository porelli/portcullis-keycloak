<#-- The CONFIGURE_TOTP override's refusal (contract §8.1 "Authenticator-app
     codes"): the message and a link back to the Sign-in page. Nothing was
     generated or stored. Every value relies on FreeMarker's HTML
     auto-escaping, never unescaped. -->
<#import "template.ftl" as layout>
<#import "portcullis-banner.ftl" as pcb>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("portcullisTotpRefusedTitle")}
    <#elseif section = "form">
        <#if !(portcullisBannerShown!false)><@pcb.banner/></#if>
        <div id="portcullis-totp-refused">
            <div class="pc-alert pc-alert--warn" role="status">
                <svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>
                <div><p>${msg(portcullis.message)}</p></div>
            </div>
            <div class="pc-actions">
                <a id="portcullis-sign-in-methods" class="${(properties.kcButtonDefaultClass)!""}" href="${portcullis.signinUrl}">${msg("portcullisSignInMethods")}</a>
            </div>
        </div>
    </#if>
</@layout.registrationLayout>
