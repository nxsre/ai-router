/*
 * Sanitize HTML produced from Markdown or other rich text before using dangerouslySetInnerHTML.
 */
import DOMPurify from 'dompurify';
import { marked } from 'marked';

/**
 * @param {string} markdown
 * @returns {string}
 */
export function sanitizeMarkedMarkdown(markdown) {
  if (!markdown) return '';
  const html = marked.parse(String(markdown));
  return DOMPurify.sanitize(html);
}

/**
 * @param {string} html
 * @returns {string}
 */
export function sanitizeHtml(html) {
  if (!html) return '';
  return DOMPurify.sanitize(String(html));
}
