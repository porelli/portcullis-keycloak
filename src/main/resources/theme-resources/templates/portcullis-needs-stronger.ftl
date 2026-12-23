<#-- portcullis-template's page (contract §8.1 "Native-OIDC apps"): the copy of
     mockup signin-people.html section 2, which group-gate's needs-stronger
     page matches. Every value relies on FreeMarker's HTML auto-escaping
     (Keycloak renders .ftl with the HTML output format), never unescaped.
     In an impersonated session the attribute impersonation (the banner,
     D43) is set and shown first. -->
<#import "template.ftl" as layout>
<#import "portcullis-banner.ftl" as pcb>
<#-- "a <b>password</b> and a <b>security key</b>": bold only the method words where asked. -->
<#macro methods list bold=false><#list list as m>${msg("portcullisArticle_" + m)} <#if bold><b>${msg("portcullisMethod_" + m)}</b><#else>${msg("portcullisMethod_" + m)}</#if><#sep> ${msg("portcullisAnd")} </#sep></#list></#macro>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("portcullisNeedsStrongerTitle", portcullis.app)}
    <#elseif section = "form">
        <#if !(portcullisBannerShown!false)><@pcb.banner/></#if>
        <div id="needs-stronger">
            <p>
                <#if portcullis.signedIn?has_content>
                    ${msg("portcullisNeedsStrongerSignedIn")} <@methods list=portcullis.signedIn bold=true/>.
                <#else>
                    ${msg("portcullisNeedsStrongerSignedInNothing", portcullis.app)}
                </#if>
                ${msg("portcullisNeedsStrongerAccepts", portcullis.app)}
            </p>
            <ul class="pc-list">
                <#list portcullis.alternatives as alternative>
                    <li><#if alternative.methods?seq_contains("password") || alternative.methods?seq_contains("totp")><svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5"/></svg><#else><svg class="ic" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg></#if><span><@methods list=alternative.methods/><#if alternative.notSetUp> <span class="portcullis-sub pc-sub">— ${msg("portcullisNeedsStrongerNotSetUp")}</span><#elseif alternative.noAuthenticator> <span class="portcullis-sub pc-sub">— ${msg("portcullisNeedsStrongerNoAuthenticator")}</span></#if></span></li>
                </#list>
            </ul>
            <div class="pc-actions">
                <#if portcullis.setUpPasskey><a id="portcullis-set-up-passkey" class="${(properties.kcButtonPrimaryClass)!""}" href="${portcullis.signinUrl}">${msg("portcullisSetUpPasskey")}</a></#if>
                <#if portcullis.setUpSecurityKey><a id="portcullis-set-up-security-key" class="${(properties.kcButtonPrimaryClass)!""}" href="${portcullis.signinUrl}">${msg("portcullisSetUpSecurityKey")}</a></#if>
                <#if portcullis.setUpAuthenticator><a id="portcullis-set-up-authenticator" class="${(properties.kcButtonPrimaryClass)!""}" href="${portcullis.signinUrl}">${msg("portcullisSetUpAuthenticator")}</a></#if>
                <a id="portcullis-sign-in-methods" class="${(properties.kcButtonDefaultClass)!""}" href="${portcullis.signinUrl}">${msg("portcullisSignInMethods")}</a>
                <#if portcullis.askAdmin><span class="portcullis-sub pc-sub">${msg("portcullisAskAdmin")}</span></#if>
            </div>
        </div>
    </#if>
</@layout.registrationLayout>
