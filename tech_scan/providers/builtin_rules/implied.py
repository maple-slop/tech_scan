from __future__ import annotations

from dataclasses import dataclass

from tech_scan.models import DIM_BACKEND, DIM_CDN_WAF_SERVER, DIM_CMS, DIM_FRONTEND


@dataclass(frozen=True, slots=True)
class ImpliedRule:
    source_name: str
    source_dimension: str
    target_name: str
    target_dimension: str
    confidence: int


RULES: tuple[ImpliedRule, ...] = (
    # CDN / WAF / Server
    ImpliedRule(
        "Akamai Bot Manager", DIM_CDN_WAF_SERVER, "Akamai", DIM_CDN_WAF_SERVER, 80
    ),
    # Frontend -> Frontend
    ImpliedRule("Gatsby", DIM_FRONTEND, "React", DIM_FRONTEND, 50),
    ImpliedRule("Next.js", DIM_FRONTEND, "React", DIM_FRONTEND, 50),
    ImpliedRule("Nuxt", DIM_FRONTEND, "Vue.js", DIM_FRONTEND, 50),
    ImpliedRule("Remix", DIM_FRONTEND, "React", DIM_FRONTEND, 50),
    ImpliedRule("SvelteKit", DIM_FRONTEND, "Svelte", DIM_FRONTEND, 50),
    # Backend -> Backend
    ImpliedRule("ASP.NET Core", DIM_BACKEND, "ASP.NET", DIM_BACKEND, 50),
    ImpliedRule("ASP.NET MVC/Core", DIM_BACKEND, "ASP.NET", DIM_BACKEND, 50),
    ImpliedRule("ASP.NET Web Forms", DIM_BACKEND, "ASP.NET", DIM_BACKEND, 50),
    ImpliedRule("Apache Tomcat", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("CakePHP", DIM_BACKEND, "PHP", DIM_BACKEND, 50),
    ImpliedRule("CodeIgniter", DIM_BACKEND, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Django", DIM_BACKEND, "Python", DIM_BACKEND, 50),
    ImpliedRule("Express", DIM_BACKEND, "Node.js", DIM_BACKEND, 50),
    ImpliedRule("Flask", DIM_BACKEND, "Python", DIM_BACKEND, 50),
    ImpliedRule("Hono", DIM_BACKEND, "Node.js", DIM_BACKEND, 50),
    ImpliedRule("JBoss/WildFly", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("JSP", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("Java EE/Jakarta EE", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("Java Servlet", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("JavaServer Faces", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("Jetty", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("Koa", DIM_BACKEND, "Node.js", DIM_BACKEND, 50),
    ImpliedRule("Laravel", DIM_BACKEND, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Livewire", DIM_BACKEND, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Ruby on Rails", DIM_BACKEND, "Ruby", DIM_BACKEND, 50),
    ImpliedRule("Sails.js", DIM_BACKEND, "Node.js", DIM_BACKEND, 50),
    ImpliedRule("Spring", DIM_BACKEND, "Java", DIM_BACKEND, 50),
    ImpliedRule("Symfony", DIM_BACKEND, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Yii", DIM_BACKEND, "PHP", DIM_BACKEND, 50),
    ImpliedRule("total.js", DIM_BACKEND, "Node.js", DIM_BACKEND, 50),
    # CMS -> Backend
    ImpliedRule("Adobe Experience Manager", DIM_CMS, "Java", DIM_BACKEND, 50),
    ImpliedRule("Craft CMS", DIM_CMS, "PHP", DIM_BACKEND, 50),
    ImpliedRule("CrafterCMS", DIM_CMS, "Java", DIM_BACKEND, 50),
    ImpliedRule("Drupal", DIM_CMS, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Ghost", DIM_CMS, "Node.js", DIM_BACKEND, 50),
    ImpliedRule("Joomla", DIM_CMS, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Liferay", DIM_CMS, "Java", DIM_BACKEND, 50),
    ImpliedRule("Magento", DIM_CMS, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Shopware", DIM_CMS, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Sitecore", DIM_CMS, "ASP.NET", DIM_BACKEND, 50),
    ImpliedRule("Sitefinity", DIM_CMS, "ASP.NET", DIM_BACKEND, 50),
    ImpliedRule("TYPO3", DIM_CMS, "PHP", DIM_BACKEND, 50),
    ImpliedRule("Umbraco", DIM_CMS, "ASP.NET", DIM_BACKEND, 50),
    ImpliedRule("WordPress", DIM_CMS, "PHP", DIM_BACKEND, 50),
)
