import { defineComponent, defineAction } from "@openuidev/react-lang";
import { openuiLibrary } from "@openuidev/react-ui";
import { z } from "zod";

import { TargetHeader } from "@/components/recon/TargetHeader";
import { ReconStat } from "@/components/recon/ReconStat";
import { SubdomainTable } from "@/components/recon/SubdomainTable";
import { PortTile } from "@/components/recon/PortTile";
import { PortGrid } from "@/components/recon/PortGrid";
import { WebStack } from "@/components/recon/WebStack";
import { Finding } from "@/components/recon/Finding";
import { AttackPath } from "@/components/recon/AttackPath";
import { PathTable } from "@/components/recon/PathTable";
import { EndpointTable } from "@/components/recon/EndpointTable";

const TargetHeaderComponent = defineComponent({
  name: "TargetHeader",
  description:
    "War-room header locking onto the scanned target. domain is the hostname, ip the resolved address, server the detected server software or cert issuer, scannedAt a human-readable scan timestamp.",
  props: z.object({
    domain: z.string(),
    ip: z.string(),
    server: z.string(),
    scannedAt: z.string(),
  }),
  component: ({ props }) => <TargetHeader {...props} />,
});

const ReconStatComponent = defineComponent({
  name: "ReconStat",
  description:
    'One KPI tile for the recon war room. value is preformatted short text, e.g. "12". tone is "good", "warn", "bad", or "neutral".',
  props: z.object({
    label: z.string(),
    value: z.string(),
    tone: z.enum(["good", "warn", "bad", "neutral"]),
  }),
  component: ({ props }) => <ReconStat {...props} />,
});

const SubdomainTableComponent = defineComponent({
  name: "SubdomainTable",
  description:
    "Live subdomain table with client-side sort and filter. Four parallel column arrays of equal length: hosts, ips, statuses (HTTP status or \"-\"), titles (page title or CNAME, may be empty).",
  props: z.object({
    hosts: z.array(z.string()),
    ips: z.array(z.string()),
    statuses: z.array(z.string()),
    titles: z.array(z.string()),
  }),
  component: ({ props }) => <SubdomainTable {...props} />,
});

const PortTileComponent = defineComponent({
  name: "PortTile",
  description:
    'One TCP port result. port is the number, service the protocol name, state is "open" or "closed", banner the grabbed banner (may be empty).',
  props: z.object({
    port: z.number(),
    service: z.string(),
    state: z.enum(["open", "closed"]),
    banner: z.string(),
  }),
  component: ({ props }) => <PortTile {...props} />,
});

const PortGridComponent = defineComponent({
  name: "PortGrid",
  description: "Grid of PortTile children showing the port scan results.",
  props: z.object({ ports: z.array(PortTileComponent.ref) }),
  component: ({ props, renderNode }) => <PortGrid ports={renderNode(props.ports)} />,
});

const WebStackComponent = defineComponent({
  name: "WebStack",
  description: "Fingerprint badges for the detected web stack. items is a list of technology names.",
  props: z.object({ items: z.array(z.string()) }),
  component: ({ props }) => <WebStack {...props} />,
});

const FindingComponent = defineComponent({
  name: "Finding",
  description:
    'One security finding card. severity is "critical", "high", "medium", "low", or "info". title is short, evidence cites the measured data, fix is the remediation.',
  props: z.object({
    severity: z.enum(["critical", "high", "medium", "low", "info"]),
    title: z.string(),
    evidence: z.string(),
    fix: z.string(),
  }),
  component: ({ props }) => <Finding {...props} />,
});

const AttackPathComponent = defineComponent({
  name: "AttackPath",
  description: "A numbered kill-chain path derived from the findings, ordered from perimeter access to escalation.",
  props: z.object({ steps: z.array(z.string()) }),
  component: ({ props }) => <AttackPath {...props} />,
});

const PathTableComponent = defineComponent({
  name: "PathTable",
  description:
    'Sensitive-path probe results with a filter. Four parallel column arrays of equal length: paths (e.g. "/.git/HEAD"), labels (what the file is), verdicts ("exposed", "present", or "gone"), details (status and signature note).',
  props: z.object({
    paths: z.array(z.string()),
    labels: z.array(z.string()),
    verdicts: z.array(z.string()),
    details: z.array(z.string()),
  }),
  component: ({ props }) => <PathTable {...props} />,
});

const EndpointTableComponent = defineComponent({
  name: "EndpointTable",
  description:
    "Historical endpoints recovered from the Wayback Machine. Two parallel column arrays of equal length: urls and dates (last archived, e.g. 2021-03-14, may be empty).",
  props: z.object({
    urls: z.array(z.string()),
    dates: z.array(z.string()),
  }),
  component: ({ props }) => <EndpointTable {...props} />,
});

const CopyReport = defineAction({
  name: "CopyReport",
  description: "Copy the recon report text to the user's clipboard.",
  params: z.object({ text: z.string() }),
});

/**
 * The Reconburn library: the built-in OpenUI components (Stack, TextContent,
 * Button, charts, tables, forms) plus the war-room recon components.
 */
export const library = openuiLibrary.extend({
  components: {
    add: [
      TargetHeaderComponent,
      ReconStatComponent,
      SubdomainTableComponent,
      PortTileComponent,
      PortGridComponent,
      WebStackComponent,
      FindingComponent,
      AttackPathComponent,
      PathTableComponent,
      EndpointTableComponent,
    ],
  },
  actions: { add: [CopyReport] },
});

export default library;
