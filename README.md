# Java (Spring Boot) — Social Media Data Leak Analyzer

## Run
```bash
mvn spring-boot:run
# Open http://localhost:8080
```

## Notes
- Upload a CSV with columns: `id, text, created_at, visibility`
- Uses regex + libphonenumber for detection; shows redacted text and a risk score.
