INSERT INTO policies (control_code, framework, version, rego_bundle_sha256, is_active)
VALUES (
  'GH-BR-001',
  'SOC2',
  '1.0.0',
  '0000000000000000000000000000000000000000000000000000000000000000',
  true
)
ON CONFLICT (control_code, version) DO NOTHING;
