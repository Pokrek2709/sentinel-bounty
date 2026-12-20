package fixture

import "html/template"

func staticBadge() template.HTML {
	return template.HTML("<b>verified</b>")
}
