//! Rendering of the template bodies with minijinja.

use std::sync::Arc;

use anyhow::{Result, anyhow};
use minijinja::syntax::SyntaxConfig;
use minijinja::{Environment, Error, ErrorKind, UndefinedBehavior, context};

use crate::bw::{Reference, SecretSource};
use crate::extract::Template;

pub struct Renderer {
    env: Environment<'static>,
}

impl Renderer {
    /// A renderer whose `bw("[folder/]entry[#field]")` helper reads secrets from `secrets`.
    ///
    /// Jinja unescapes string literals first: an escaped `/` is written `bw('folder/a\\/b')`.
    pub fn new(secrets: Arc<dyn SecretSource>) -> Self {
        let mut env = Environment::new();
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_syntax(
            SyntaxConfig::builder()
                .keep_trailing_newline(true)
                .build()
                .expect("default delimiters are valid"),
        );
        env.add_function("bw", move |reference: &str| -> Result<String, Error> {
            Reference::parse(reference)
                .and_then(|reference| secrets.get(&reference))
                .map_err(|e| Error::new(ErrorKind::InvalidOperation, format!("bw: {e:#}")))
        });
        Renderer { env }
    }

    pub fn render(&self, template: &Template) -> Result<String> {
        let origin = template.origin();
        self.env
            .template_from_named_str(&origin, &template.body)
            .and_then(|t| t.render(context! {}))
            .map_err(|e| {
                // minijinja counts lines from the start of the body, the header is just before
                let line = template.line + e.line().unwrap_or(1);
                let message = match (e.kind(), e.detail()) {
                    // raised by bw, the detail says it all
                    (ErrorKind::InvalidOperation, Some(detail)) => detail.to_string(),
                    (kind, Some(detail)) => format!("{kind}: {detail}"),
                    (kind, None) => kind.to_string(),
                };
                anyhow!("{}:{line}: {message}", template.source.display())
            })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::bw::Placeholder;
    use crate::extract::extract;

    /// Answers `value-of(<reference>)` and remembers the references it was asked for.
    #[derive(Default)]
    struct FakeSource(Mutex<Vec<String>>);

    impl SecretSource for FakeSource {
        fn get(&self, reference: &Reference) -> Result<String> {
            if reference.entry == "missing" {
                anyhow::bail!("not found");
            }
            self.0.lock().unwrap().push(reference.to_string());
            Ok(format!("value-of({reference})"))
        }
    }

    fn template(content: &str) -> Template {
        extract("config.nix", content).unwrap().remove(0)
    }

    fn render(content: &str) -> Result<String> {
        Renderer::new(Arc::new(FakeSource::default())).render(&template(content))
    }

    #[test]
    fn secrets_are_replaced() {
        let source = Arc::new(FakeSource::default());
        let rendered = Renderer::new(source.clone())
            .render(&template(
                "# file:/a\n# A={{ bw(\"smtp\") }}\n# B={{ bw('services/router#api key') }}\n",
            ))
            .unwrap();
        assert_eq!(
            rendered,
            "A=value-of(smtp)\nB=value-of(services/router#api key)\n"
        );
        assert_eq!(
            *source.0.lock().unwrap(),
            ["smtp", "services/router#api key"]
        );
    }

    #[test]
    fn slashes_in_names_are_escaped_twice_in_jinja_strings() {
        let source = Arc::new(FakeSource::default());
        Renderer::new(source.clone())
            .render(&template(
                "# file:/a\n# A={{ bw('folder/entry\\\\/name#attribute/name') }}\n",
            ))
            .unwrap();
        assert_eq!(
            *source.0.lock().unwrap(),
            [r"folder/entry\/name#attribute/name"]
        );
    }

    #[test]
    fn jinja_features_work() {
        assert_eq!(
            render("# file:/a\n# {{ bw('smtp') | upper }}\n# {% if true %}yes{% endif %}\n")
                .unwrap(),
            "VALUE-OF(SMTP)\nyes\n"
        );
    }

    #[test]
    fn placeholder_hides_secrets() {
        let rendered = Renderer::new(Arc::new(Placeholder))
            .render(&template("# file:/a\n# A={{ bw('smtp') }}\n"))
            .unwrap();
        assert_eq!(rendered, "A=SECRET\n");
    }

    #[test]
    fn placeholder_still_validates_references() {
        let error = Renderer::new(Arc::new(Placeholder))
            .render(&template("# file:/a\n# A={{ bw('smtp/') }}\n"))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("bw expression must contain entry name: smtp/"),
            "{error}"
        );
    }

    #[test]
    fn errors_point_to_the_source_line() {
        let error = render("\n# file:/a\n# ok\n# {{ nope('x') }}\n").unwrap_err();
        assert_eq!(
            error.to_string(),
            "config.nix:4: unknown function: nope is unknown"
        );

        let error = render("# file:/a\n# {{ undefined_var }}\n").unwrap_err();
        assert!(error.to_string().starts_with("config.nix:2: "), "{error}");

        let error = render("# file:/a\n# {{ bw('missing') }}\n").unwrap_err();
        assert!(error.to_string().contains("bw: not found"), "{error}");
    }
}
