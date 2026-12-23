<#-- The extension's impersonation page (contract §8.1 "Impersonation", D42, D43):
     mode refused (the start refused, or "Not while you are signed in as <person>"),
     ended ("Your session as <person> has ended.", with Sign in again and no Stop) or needs (an app's template the
     administrator's sign-in doesn't meet). Every mode shows the banner when the
     attribute impersonation is set, and Stop links to people.<domain>/impersonation/stop.
     Every value relies on FreeMarker's HTML auto-escaping, never unescaped. -->
<#import "template.ftl" as layout>
<#import "portcullis-banner.ftl" as pcb>
<#macro methods list><#list list as m>${msg("portcullisArticle_" + m)} ${msg("portcullisMethod_" + m)}<#sep> ${msg("portcullisOr")} </#sep></#list></#macro>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        <#if portcullis.mode = "ended">
            ${msg("portcullisImpersonationEndedTitle")}
        <#elseif portcullis.mode = "needs">
            ${msg("portcullisNeedsStrongerTitle", portcullis.app)}
        <#else>
            ${msg("portcullisImpersonationRefusedTitle")}
        </#if>
    <#elseif section = "form">
        <#if !(portcullisBannerShown!false)><@pcb.banner/></#if>
        <div id="impersonating" data-mode="${portcullis.mode}">
            <p>
                <#if portcullis.mode = "ended">
                    ${msg("portcullisImpersonationEnded", portcullis.person!"")}
                <#elseif portcullis.mode = "needs">
                    ${portcullis.app} ${msg("portcullisImpersonationNeeds")} <@methods list=portcullis.methods/>. ${msg("portcullisImpersonationNeedsWhy", portcullis.admin!"", portcullis.person!"")}
                <#elseif portcullis.start>
                    ${msg("portcullisImpersonationStartRefused")}
                <#else>
                    ${msg("portcullisImpersonationRefused", portcullis.person!"")}
                </#if>
            </p>
            <#if portcullis.signInAgainUrl?? || portcullis.stopUrl??>
            <div class="pc-actions">
                <#if portcullis.signInAgainUrl??>
                    <a id="portcullis-impersonation-sign-in-again" class="${(properties.kcButtonPrimaryClass)!""}" href="${portcullis.signInAgainUrl}"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="m10 17 5-5-5-5"/><path d="M15 12H3"/></svg>${msg("portcullisImpersonationSignInAgain")}</a>
                </#if>
                <#if portcullis.stopUrl??>
                    <a id="portcullis-impersonation-stop" class="${(properties.kcButtonPrimaryClass)!""}" href="${portcullis.stopUrl}">${msg("portcullisImpersonationStop")}</a>
                </#if>
            </div>
            </#if>
        </div>
    </#if>
</@layout.registrationLayout>
