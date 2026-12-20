// Presets load the real files from the repo, so the self-audit preset is always the deployed template.
import wildcardIam from "../../../samples/01_wildcard_lambda_iam.yaml?raw";
import rdsNat from "../../../samples/02_unbudgeted_vpc_rds_nat.yaml?raw";
import publicS3 from "../../../samples/03_public_s3_open_sg.yaml?raw";
import selfTemplate from "../../../template.yaml?raw";
import type { IconName } from "../components/icons";

export interface Preset {
  id: string;
  label: string;
  description: string;
  icon: IconName;
  body: string;
}

export const PRESETS: Preset[] = [
  {
    id: "iam",
    label: "Wildcard IAM Action",
    description: "Intentionally vulnerable SAM template with Action: '*' and open resources.",
    icon: "key",
    body: wildcardIam,
  },
  {
    id: "cost",
    label: "Unbudgeted RDS & NAT",
    description: "High-cost multi-AZ DB and unbudgeted NAT gateway infrastructure.",
    icon: "dollar",
    body: rdsNat,
  },
  {
    id: "s3",
    label: "Public S3 & Open Ports",
    description: "Public S3 bucket with no declared encryption, and unrestricted SG ingress rules.",
    icon: "lock",
    body: publicS3,
  },
  {
    id: "self",
    label: "CloudSentry Self-Audit",
    description: "Our own template.yaml, which passes all 12 checks with zero findings.",
    icon: "shieldCheck",
    body: selfTemplate,
  },
];
