import type { NetworkClass } from '../../asn/index.ts';
import type { FilterableRecord, TlsPostureValue } from '../../filter/index.ts';

/** 3D Cartesian coordinate vector, renderer-agnostic. */
export interface Vec3 {
  readonly x: number;
  readonly y: number;
  readonly z: number;
}

/** High-level post-quantum cryptographic posture classification for 3D entities. */
export type PqcPosture =
  | 'PQC_PROTECTED'
  | 'PQC_OFFERED_CLASSICAL_SELECTED'
  | 'WEAK_OR_DEPRECATED';

/** Supported 3D visualization modes. */
//bsq:future-use gofastercloud/wasmshark#5
export type Viz3dMode = 'constellation' | 'waterfall';

/** Supported camera preset identifiers for the 3D viewport. */
//bsq:future-use gofastercloud/wasmshark#5
export type CameraPreset =
  | 'overview'
  | 'pqc_audit'
  | 'anomaly_focus'
  | 'selected_flow';

/** Colouring mode for 3D nodes, conduits, and waterfall points. */
export type ColorMode = 'pqc' | 'protocol';

/** Renderer-agnostic colour and emissive posture descriptor. */
export interface ColorSpec {
  readonly hex: string;
  readonly rgb: readonly [number, number, number];
  readonly emissiveHex: string;
  readonly emissiveIntensity: number;
  readonly pulseSpeed: number;
  readonly opacity: number;
  readonly label: string;
}

/**
 * Dissected packet input consumed by 3D layout and filter-sync builders.
 * Reuses {@link FilterableRecord} fields so display-filter evaluation
 * works directly without duplicating record structures.
 */
export interface VizPacketInput extends FilterableRecord {
  readonly index: number;
  readonly timestampSec: number;
  readonly length: number;
  readonly srcIp: string;
  readonly dstIp: string;
  readonly protocol: string;
  readonly sessionId?: string;
  readonly pqcPosture?: PqcPosture;
  readonly pqcOffered?: boolean;
  readonly networkClassSrc?: NetworkClass;
  readonly networkClassDst?: NetworkClass;
}

/** Orbital ASN or subnet ring in Mode 1 (Constellation). */
export interface AsnRing {
  readonly id: string;
  readonly asn: string | null;
  readonly org: string;
  readonly networkClass: NetworkClass | 'UNKNOWN';
  readonly cidr?: string;
  readonly center: Vec3;
  readonly radius: number;
  readonly hostIds: readonly string[];
  readonly packetCount: number;
  readonly byteCount: number;
  readonly protocols: readonly string[];
  readonly ja4List: readonly string[];
  readonly posture: PqcPosture;
  readonly hasAnomaly: boolean;
}

/** Host endpoint node placed on an orbital {@link AsnRing}. */
export interface HostNode {
  readonly id: string;
  readonly ip: string;
  readonly ringId: string;
  readonly asn: string | null;
  readonly org: string;
  readonly position: Vec3;
  readonly radius: number;
  readonly packetCount: number;
  readonly byteCount: number;
  readonly protocols: readonly string[];
  readonly ja4List: readonly string[];
  readonly posture: PqcPosture;
  readonly hasAnomaly: boolean;
  readonly packetIndices: readonly number[];
}

/** Directional flow conduit connecting two {@link HostNode}s via a cubic Bezier curve. */
export interface FlowConduit {
  readonly id: string;
  readonly sessionId?: string;
  readonly srcIp: string;
  readonly dstIp: string;
  readonly srcRingId: string;
  readonly dstRingId: string;
  readonly protocol: string;
  readonly srcPort?: number;
  readonly dstPort?: number;
  readonly controlPoints: readonly [Vec3, Vec3, Vec3, Vec3];
  readonly packetCount: number;
  readonly byteCount: number;
  readonly posture: PqcPosture;
  readonly hasAnomaly: boolean;
  readonly ja4?: string;
  readonly sni?: string;
  readonly packetIndices: readonly number[];
}

/** Complete Mode 1 (Constellation) 3D topology graph. */
export interface ConstellationGraph {
  readonly mode: 'constellation';
  readonly rings: readonly AsnRing[];
  readonly nodes: readonly HostNode[];
  readonly conduits: readonly FlowConduit[];
  readonly totalPackets: number;
  readonly totalBytes: number;
}

/** Single packet projection point in Mode 2 (3D Time-Strata Waterfall). */
export interface StrataPoint {
  readonly packetIndex: number;
  readonly timestampSec: number;
  readonly position: Vec3;
  readonly srcIp: string;
  readonly dstIp: string;
  readonly protocol: string;
  readonly port: number;
  readonly flowId: string;
  readonly ringId: string;
  readonly posture: PqcPosture;
  readonly hasAnomaly: boolean;
  readonly length: number;
  readonly ja4?: string;
}

/** Complete Mode 2 (3D Time-Strata Waterfall) scene projection. */
export interface WaterfallScene {
  readonly mode: 'waterfall';
  readonly points: readonly StrataPoint[];
  readonly minTimestampSec: number;
  readonly maxTimestampSec: number;
  readonly strataLabels: readonly string[];
  readonly laneIds: readonly string[];
}

/** Structured tooltip/HUD metadata for a hovered 3D entity. */
export interface HoverTargetInfo {
  readonly kind: 'host' | 'ring' | 'conduit' | 'point';
  readonly id: string;
  readonly ip?: string;
  readonly srcIp?: string;
  readonly dstIp?: string;
  readonly asn: string | null;
  readonly org: string;
  readonly packetCount: number;
  readonly byteCount: number;
  readonly activeProtocols: readonly string[];
  readonly ja4: readonly string[];
  readonly pqcBadge: PqcPosture;
  readonly hasAnomaly: boolean;
}

/** Clicked/selected 3D entity used for bi-directional filter synchronisation. */
export type SelectionTarget =
  | {
      readonly kind: 'host';
      readonly ip: string;
      readonly ringId?: string;
    }
  | {
      readonly kind: 'ring';
      readonly ringId: string;
      readonly asn?: string | null;
      readonly org?: string;
      readonly cidr?: string;
    }
  | {
      readonly kind: 'conduit';
      readonly conduitId: string;
      readonly srcIp: string;
      readonly dstIp: string;
      readonly protocol?: string;
      readonly dstPort?: number;
      readonly sessionId?: string;
    }
  | {
      readonly kind: 'point';
      readonly packetIndex: number;
      readonly srcIp: string;
      readonly dstIp: string;
      readonly protocol: string;
    };

/** Helper re-export type for callers bridging TLS posture values. */
export type PacketTlsPosture = TlsPostureValue;
