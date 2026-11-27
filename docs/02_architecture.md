# Architecture and data flow

![Layered architecture](diagrams/architecture.png)

Browser (`static/`) uses the FastAPI routes in `app/main.py`. `app/services.py` enforces authorization and coordinates validation, case storage, audit and report operations. `app/engine/` implements static parsing, rules, URL features, classifier, Hybrid V3 and reports. `app/ioc_service.py` reads the latest stored analyses for correlation. `app/repository.py` uses parameterized SQLite queries and an audit hash chain. Raw evidence remains on the local filesystem. Fixtures and offline scripts provide repeatable evaluation.

![Data-flow diagram and trust boundary](diagrams/dfd.png)

Trust boundaries: the browser and uploaded EML are untrusted; authentication and authorization are enforced at the API/service boundary. Parsed strings remain untrusted when rendered or exported. SQLite, local evidence and the trained model are trusted local resources only under host access controls. The application does not cross the external website, DNS or attachment execution boundary during analysis.

ML input is a normalized URL string; its output is a 32-dimensional lexical feature vector, then a Random Forest risk score and prediction. Decision-path contributions explain the score. The ML classifier has no authority to override the email-level rule verdict in Hybrid V3. Report export creates a privacy-reduced copy and computes its canonical JSON hash. IOC correlation operates on typed exact indicator values, not a learned campaign classifier.
