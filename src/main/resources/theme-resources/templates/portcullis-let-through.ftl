<#-- The sign-in flow's last page (contract §8.1 "Let through"): shown once after a real
     interactive sign-in. The form posts to the required action with nothing in it; Keycloak
     then goes on exactly as without this page (next required action, or the redirect with
     the code). js/portcullis-let-through.js posts it after the gate's rise (at once with
     reduced motion); without scripts the <noscript> Continue button does. The host relies on
     FreeMarker's HTML auto-escaping, never unescaped. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("portcullisLetThroughTitle")}
    <#elseif section = "form">
        <div id="portcullis-let-through" class="portcullis-let-through">
            <p id="portcullis-let-through-text" class="portcullis-let-through-text"><span class="portcullis-let-through-tick" aria-hidden="true">&#10003;</span>
                <#if portcullisLetThrough.host??>${msg("portcullisLetThroughHost", portcullisLetThrough.host)}<#else>${msg("portcullisLetThroughApp")}</#if></p>
            <form id="portcullis-let-through-form" action="${url.loginAction}" method="post">
                <noscript><input id="portcullis-let-through-continue" class="${(properties.kcButtonPrimaryClass)!""}" type="submit" value="${msg("portcullisLetThroughContinue")}"/></noscript>
            </form>
        </div>
        <script src="${url.resourcesPath}/js/portcullis-let-through.js"></script>
    </#if>
</@layout.registrationLayout>
