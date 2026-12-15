package web

// clue kinds: header, cookie, cookie-prefix, body, generator.
type clue struct {
	Kind string
	Name string
	Need string
}

type signature struct {
	Name       string
	Category   string
	Confidence string
	Clues      []clue
}

func signatures() []signature {
	h := func(name, need, conf string) clue { return clue{Kind: "header", Name: name, Need: need} }
	_ = h
	return []signature{
		{Name: "nginx", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "nginx"}}},
		{Name: "Apache", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "apache"}}},
		{Name: "Microsoft IIS", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "microsoft-iis"}}},
		{Name: "OpenResty", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "openresty"}}},
		{Name: "Caddy", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "caddy"}}},
		{Name: "LiteSpeed", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "litespeed"}}},
		{Name: "Envoy", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "envoy"}}},
		{Name: "Kestrel", Category: "web-server", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "kestrel"}}},
		{Name: "Cloudflare", Category: "cdn", Confidence: "high", Clues: []clue{{Kind: "header", Name: "cf-ray", Need: "*"}, {Kind: "header", Name: "server", Need: "cloudflare"}}},
		{Name: "Amazon CloudFront", Category: "cdn", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-amz-cf-id", Need: "*"}, {Kind: "header", Name: "via", Need: "cloudfront"}}},
		{Name: "Fastly", Category: "cdn", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-fastly-request-id", Need: "*"}, {Kind: "header", Name: "via", Need: "fastly"}, {Kind: "header", Name: "server", Need: "fastly"}}},
		{Name: "Akamai", Category: "cdn", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-akamai-transformed", Need: "*"}, {Kind: "header", Name: "server", Need: "akamaighost"}}},
		{Name: "Vercel", Category: "paas", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-vercel-id", Need: "*"}, {Kind: "header", Name: "server", Need: "vercel"}}},
		{Name: "Netlify", Category: "paas", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-nf-request-id", Need: "*"}, {Kind: "header", Name: "server", Need: "netlify"}}},
		{Name: "GitHub", Category: "hosting", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "github.com"}}},
		{Name: "Fly.io", Category: "paas", Confidence: "high", Clues: []clue{{Kind: "header", Name: "fly-request-id", Need: "*"}, {Kind: "header", Name: "server", Need: "fly.io"}}},
		{Name: "Heroku", Category: "paas", Confidence: "medium", Clues: []clue{{Kind: "header", Name: "via", Need: "vegur"}}},
		{Name: "Amazon S3", Category: "hosting", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "amazons3"}}},
		{Name: "AWS Elastic Load Balancing", Category: "hosting", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "awselb"}, {Kind: "cookie-prefix", Need: "awsalb"}}},
		{Name: "Pantheon", Category: "hosting", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "pantheon"}}},
		{Name: "Acquia", Category: "hosting", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-ah-environment", Need: "*"}}},
		{Name: "WP Engine", Category: "hosting", Confidence: "medium", Clues: []clue{{Kind: "header", Name: "x-powered-by", Need: "wp engine"}, {Kind: "body", Need: "wpengine.com"}}},
		{Name: "Sucuri", Category: "waf", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-sucuri-id", Need: "*"}, {Kind: "header", Name: "server", Need: "sucuri"}}},
		{Name: "Imperva", Category: "waf", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-cdn", Need: "imperva"}, {Kind: "header", Name: "x-cdn", Need: "incapsula"}, {Kind: "cookie-prefix", Need: "visid_incap"}}},
		{Name: "DataDome", Category: "waf", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-datadome", Need: "*"}}},
		{Name: "WordPress", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "body", Need: "wp-content/"}, {Kind: "body", Need: "wp-includes/"}, {Kind: "generator", Need: "wordpress"}, {Kind: "header", Name: "link", Need: "api.w.org"}, {Kind: "cookie-prefix", Need: "wordpress_"}}},
		{Name: "WooCommerce", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "body", Need: "woocommerce"}, {Kind: "body", Need: "/plugins/woocommerce/"}}},
		{Name: "Drupal", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-generator", Need: "drupal"}, {Kind: "generator", Need: "drupal"}, {Kind: "body", Need: "drupal-settings-json"}}},
		{Name: "Joomla", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "generator", Need: "joomla"}, {Kind: "body", Need: "/media/system/js/"}}},
		{Name: "Shopify", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-shopid", Need: "*"}, {Kind: "body", Need: "cdn.shopify.com"}}},
		{Name: "Squarespace", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "header", Name: "server", Need: "squarespace"}, {Kind: "body", Need: "squarespace.com"}}},
		{Name: "Wix", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-wix-request-id", Need: "*"}, {Kind: "body", Need: "wixstatic.com"}}},
		{Name: "Ghost", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "generator", Need: "ghost"}}},
		{Name: "Webflow", Category: "cms", Confidence: "high", Clues: []clue{{Kind: "body", Need: "data-wf-site"}, {Kind: "body", Need: "webflow.js"}}},
		{Name: "Magento", Category: "cms", Confidence: "medium", Clues: []clue{{Kind: "header", Name: "x-magento-vary", Need: "*"}, {Kind: "generator", Need: "magento"}}},
		{Name: "Next.js", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-powered-by", Need: "next.js"}, {Kind: "body", Need: "__next_data__"}}},
		{Name: "Nuxt", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "body", Need: "__nuxt__"}, {Kind: "body", Need: "/_nuxt/"}}},
		{Name: "Gatsby", Category: "framework", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "___gatsby"}}},
		{Name: "Remix", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "body", Need: "__remixcontext"}}},
		{Name: "SvelteKit", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "body", Need: "__sveltekit"}}},
		{Name: "Angular", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "body", Need: "ng-version="}}},
		{Name: "Express", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-powered-by", Need: "express"}}},
		{Name: "Laravel", Category: "framework", Confidence: "high", Clues: []clue{{Kind: "cookie", Need: "laravel_session"}}},
		{Name: "Django", Category: "framework", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "csrfmiddlewaretoken"}}},
		{Name: "PHP", Category: "language", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-powered-by", Need: "php"}}},
		{Name: "ASP.NET", Category: "language", Confidence: "high", Clues: []clue{{Kind: "header", Name: "x-powered-by", Need: "asp.net"}, {Kind: "header", Name: "x-aspnet-version", Need: "*"}}},
		{Name: "React", Category: "javascript", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "data-reactroot"}, {Kind: "body", Need: "react-dom"}}},
		{Name: "Vue.js", Category: "javascript", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "vue.runtime"}, {Kind: "body", Need: "__vue__"}, {Kind: "body", Need: "vue.min.js"}}},
		{Name: "jQuery", Category: "javascript", Confidence: "high", Clues: []clue{{Kind: "body", Need: "jquery.min.js"}, {Kind: "body", Need: "jquery-"}}},
		{Name: "Bootstrap", Category: "library", Confidence: "high", Clues: []clue{{Kind: "body", Need: "bootstrap.min.css"}, {Kind: "body", Need: "bootstrap.min.js"}}},
		{Name: "htmx", Category: "javascript", Confidence: "high", Clues: []clue{{Kind: "body", Need: "htmx.min.js"}, {Kind: "body", Need: "htmx.org"}}},
		{Name: "Alpine.js", Category: "javascript", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "alpine.min.js"}, {Kind: "body", Need: "alpinejs"}}},
		{Name: "Google Analytics", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "google-analytics.com"}, {Kind: "body", Need: "googletagmanager.com/gtag"}, {Kind: "body", Need: "gtag("}}},
		{Name: "Google Tag Manager", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "googletagmanager.com/gtm.js"}}},
		{Name: "Plausible", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "plausible.io/js"}}},
		{Name: "Segment", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "cdn.segment.com"}}},
		{Name: "Hotjar", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "static.hotjar.com"}}},
		{Name: "HubSpot", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "js.hs-scripts.com"}}},
		{Name: "Intercom", Category: "service", Confidence: "high", Clues: []clue{{Kind: "body", Need: "widget.intercom.io"}}},
		{Name: "Stripe", Category: "service", Confidence: "high", Clues: []clue{{Kind: "body", Need: "js.stripe.com"}}},
		{Name: "reCAPTCHA", Category: "security", Confidence: "high", Clues: []clue{{Kind: "body", Need: "google.com/recaptcha"}}},
		{Name: "hCaptcha", Category: "security", Confidence: "high", Clues: []clue{{Kind: "body", Need: "hcaptcha.com"}}},
		{Name: "Sentry", Category: "service", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "sentry-cdn.com"}, {Kind: "body", Need: "browser.sentry-cdn.com"}}},
		{Name: "New Relic", Category: "service", Confidence: "medium", Clues: []clue{{Kind: "header", Name: "x-newrelic-app-data", Need: "*"}, {Kind: "body", Need: "bam.nr-data.net"}}},
		{Name: "Matomo", Category: "analytics", Confidence: "high", Clues: []clue{{Kind: "body", Need: "matomo.js"}, {Kind: "body", Need: "piwik.js"}}},
		{Name: "Google Fonts", Category: "library", Confidence: "high", Clues: []clue{{Kind: "body", Need: "fonts.googleapis.com"}}},
		{Name: "Font Awesome", Category: "library", Confidence: "medium", Clues: []clue{{Kind: "body", Need: "fontawesome"}, {Kind: "body", Need: "font-awesome"}}},
	}
}
