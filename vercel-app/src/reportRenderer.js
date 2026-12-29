import { marked } from "marked";
import DOMPurify from "dompurify";

export function renderSafeMarkdown(markdown) {
    return DOMPurify.sanitize(
        marked.parse(markdown),
        {
            ALLOWED_TAGS: [
                "h1", "h2", "h3", "h4", "h5", "h6",
                "p", "strong", "em", "ul", "ol", "li",
                "table", "thead", "tbody", "tr", "th", "td",
                "code", "pre", "blockquote", "hr", "br",
                "del"
            ],
            ALLOWED_ATTR: [],
            ALLOW_DATA_ATTR: false,
            ALLOW_ARIA_ATTR: false
        }
    );
}
