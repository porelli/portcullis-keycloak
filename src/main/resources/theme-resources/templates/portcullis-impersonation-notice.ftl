<#-- The person's notice at their next sign-in (contract §8.1 "The notice", D45):
     one line per unseen impersonation (ImpersonationNotice.line), or the generic
     text when impersonation.json can't be read; Continue posts to the required
     action. Every value relies on FreeMarker's HTML auto-escaping, never unescaped. -->
<#import "template.ftl" as layout>
<#import "portcullis-banner.ftl" as pcb>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("portcullisImpersonationNoticeTitle")}
    <#elseif section = "form">
        <#if !(portcullisBannerShown!false)><@pcb.banner/></#if>
        <div id="portcullis-impersonation-notice" data-generic="${portcullisNotice.generic?c}">
            <#if portcullisNotice.generic>
                <p>${msg("portcullisImpersonationNoticeGeneric")}</p>
            <#else>
                <ul class="pc-list portcullis-notice-lines">
                    <#list portcullisNotice.lines as line>
                        <li class="portcullis-notice-line"><svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><path d="M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0"/><circle cx="12" cy="12" r="3"/></svg><span>${line}</span></li>
                    </#list>
                </ul>
            </#if>
            <form id="portcullis-notice-form" action="${url.loginAction}" method="post">
                <div class="pc-actions">
                    <input id="portcullis-notice-continue" class="${(properties.kcButtonPrimaryClass)!""}" type="submit" value="${msg("portcullisImpersonationNoticeContinue")}"/>
                </div>
            </form>
        </div>
    </#if>
</@layout.registrationLayout>
