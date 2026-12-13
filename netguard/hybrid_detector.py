
"""Hybrid network intrusion detector.

Models:
    - Random Forest
    - XGBoost
    - Isolation Forest

Supported model input scope:
    - IPv4 TCP
    - IPv4 UDP

IPv6 flows and unsupported protocols are retained in the output but are
never sent to the supplied IPv4 CIC-IDS2017 ML models.

Additional layers:
    - Protocol-aware infrastructure recognition
    - QUIC candidate identification
    - Human-readable explanations
"""

from pathlib import Path
import ipaddress
import logging

import joblib
import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)


class HybridDetector:

    STRONG_INFRASTRUCTURE_ALERT_THRESHOLD = 0.90

    SUPPORTED_PROTOCOLS = {"TCP", "UDP"}

    IP_PROTOCOL_MAP = {
        1: "ICMP",
        2: "IGMP",
        6: "TCP",
        17: "UDP",
        41: "IPV6",
        47: "GRE",
        50: "ESP",
        58: "ICMPV6",
        89: "OSPF",
    }

    def __init__(
        self,
        model_dir="models/cicids2017",
        infrastructure_alert_threshold=STRONG_INFRASTRUCTURE_ALERT_THRESHOLD,
    ):

        model_dir = Path(model_dir)

        self.infrastructure_alert_threshold = float(
            infrastructure_alert_threshold
        )

        if not 0.0 <= self.infrastructure_alert_threshold <= 1.0:
            raise ValueError(
                "Infrastructure alert threshold must be between 0 and 1."
            )

        logger.info("Loading trained hybrid models from %s", model_dir)

        self.rf_bundle = joblib.load(
            model_dir / "random_forest.joblib"
        )

        self.xgb_bundle = joblib.load(
            model_dir / "xgboost.joblib"
        )

        self.iso_bundle = joblib.load(
            model_dir / "isolation_forest.joblib"
        )

        self.rf = self.rf_bundle["pipeline"]
        self.xgb = self.xgb_bundle["pipeline"]
        self.iso = self.iso_bundle["pipeline"]

        self.features = self.rf_bundle["feature_columns"]

        if self.features != self.xgb_bundle["feature_columns"]:
            raise ValueError("Random Forest feature mismatch.")

        if self.features != self.iso_bundle["feature_columns"]:
            raise ValueError("Isolation Forest feature mismatch.")

        if len(self.features) != 68:
            raise ValueError(
                f"Expected 68 CIC features, got {len(self.features)}"
            )

        self.rf_attack_index = self._get_attack_index(
            self.rf,
            "Random Forest",
        )

        self.xgb_attack_index = self._get_attack_index(
            self.xgb,
            "XGBoost",
        )

        logger.debug("Random Forest classes: %s", self.rf.classes_)
        logger.debug("XGBoost classes: %s", self.xgb.classes_)

        logger.debug("Random Forest ATTACK class index: %s", self.rf_attack_index)

        logger.debug("XGBoost ATTACK class index: %s", self.xgb_attack_index)

        logger.info("Supported model protocols: %s", sorted(self.SUPPORTED_PROTOCOLS))

        logger.info("Infrastructure alert threshold: %s", self.infrastructure_alert_threshold)

        logger.info("All three hybrid models loaded successfully.")

    # ============================================================
    # 1. GENERAL UTILITIES
    # ============================================================

    @staticmethod
    def normalize_column(name):

        return " ".join(
            str(name)
            .replace("\ufeff", "")
            .replace("\xa0", " ")
            .strip()
            .split()
        ).casefold()

    @staticmethod
    def _safe_int(value):

        if value is None:
            return None

        try:
            if pd.isna(value):
                return None
        except (TypeError, ValueError):
            pass

        try:
            return int(float(value))

        except (TypeError, ValueError, OverflowError):
            return None

    @staticmethod
    def _normalize_ip(value):

        if value is None:
            return ""

        try:
            if pd.isna(value):
                return ""
        except (TypeError, ValueError):
            pass

        value = str(value).strip().split("%", 1)[0]

        try:
            return ipaddress.ip_address(
                value
            ).compressed.lower()

        except ValueError:
            return value.lower()

    @staticmethod
    def _is_local_source(ip):

        try:
            address = ipaddress.ip_address(
                str(ip).strip().split("%", 1)[0]
            )

            return (
                address.is_private
                or address.is_loopback
                or address.is_link_local
            )

        except ValueError:
            return False

    # ============================================================
    # 2. PROTOCOL NORMALIZATION
    # ============================================================

    @classmethod
    def _normalize_protocol(cls, value):

        if value is None:
            return "UNKNOWN"

        try:
            if pd.isna(value):
                return "UNKNOWN"
        except (TypeError, ValueError):
            pass

        text = str(value).strip().upper()

        if not text:
            return "UNKNOWN"

        aliases = {
            "IPV6-ICMP": "ICMPV6",
            "ICMP6": "ICMPV6",
            "IPPROTO_TCP": "TCP",
            "IPPROTO_UDP": "UDP",
            "IPPROTO_IGMP": "IGMP",
        }

        if text in aliases:
            return aliases[text]

        if text in {
            "TCP",
            "UDP",
            "ICMP",
            "ICMPV6",
            "IGMP",
            "GRE",
            "ESP",
            "OSPF",
            "IPV6",
        }:
            return text

        # CIC-IDS2017 may provide numerical IP protocol values.
        try:
            number = int(float(text))

            return cls.IP_PROTOCOL_MAP.get(
                number,
                f"IP_PROTO_{number}",
            )

        except (ValueError, OverflowError):
            return text

    def _resolve_protocol(self, row, columns):

        protocol_column = columns.get("protocol")
        ip_protocol_column = columns.get("ip_protocol")

        raw_value = None

        if protocol_column is not None:
            raw_value = row[protocol_column]

        protocol = self._normalize_protocol(raw_value)

        # Fall back to the IP protocol number if the primary
        # protocol field is unavailable or contains OTHER.
        if protocol in {"UNKNOWN", "OTHER"}:

            if ip_protocol_column is not None:

                protocol = self._normalize_protocol(
                    row[ip_protocol_column]
                )

        return protocol

    # ============================================================
    # 3. MODEL CLASS VALIDATION
    # ============================================================

    @staticmethod
    def _get_attack_index(model, model_name):

        classes = getattr(model, "classes_", None)

        if classes is None:
            raise ValueError(
                f"{model_name} does not expose class labels."
            )

        attack_indices = []

        for index, label in enumerate(classes):

            if isinstance(label, str):

                if label.strip().upper() == "ATTACK":
                    attack_indices.append(index)

            else:

                try:
                    if float(label) == 1.0:
                        attack_indices.append(index)

                except (TypeError, ValueError):
                    pass

        if len(attack_indices) != 1:
            raise ValueError(
                f"Cannot identify a unique ATTACK class in "
                f"{model_name}. Classes: {classes}"
            )

        return attack_indices[0]

    @staticmethod
    def _attack_probability(model, X, attack_index):

        probabilities = model.predict_proba(X)

        if probabilities.shape[1] != len(model.classes_):
            raise ValueError(
                "Probability columns do not match model classes."
            )

        return probabilities[:, attack_index]

    # ============================================================
    # 4. PREPARE CIC-IDS2017 FEATURES
    # ============================================================

    def _prepare_data(self, frame):

        available = {}

        for column in frame.columns:

            key = self.normalize_column(column)

            if key in available:
                raise ValueError(
                    f"Duplicate column after normalization: {column}"
                )

            available[key] = column

        missing = [
            feature
            for feature in self.features
            if self.normalize_column(feature) not in available
        ]

        if missing:
            raise ValueError(
                f"Missing required features: {missing}\n"
                f"Available columns: {list(frame.columns)}"
            )

        X = pd.DataFrame(index=frame.index)

        for feature in self.features:

            original_column = available[
                self.normalize_column(feature)
            ]

            X[feature] = pd.to_numeric(
                frame[original_column],
                errors="coerce",
            )

        return X.replace(
            [np.inf, -np.inf],
            np.nan,
        )

    # ============================================================
    # 5. EXTRACT FLOW METADATA
    # ============================================================

    def _metadata_columns(self, frame):

        lookup = {
            self.normalize_column(column): column
            for column in frame.columns
        }

        aliases = {

            "protocol": (
                "protocol",
                "proto",
                "transport protocol",
            ),

            "src_ip": (
                "src_ip",
                "src ip",
                "source ip",
            ),

            "dst_ip": (
                "dst_ip",
                "dst ip",
                "destination ip",
            ),

            "src_port": (
                "src_port",
                "src port",
                "source port",
            ),

            "dst_port": (
                "dst_port",
                "dst port",
                "destination port",
            ),

            "packet_count": (
                "packet_count",
                "packet count",
                "total fwd packets",
            ),

            "ip_protocol": (
                "ip_protocol",
                "ip protocol",
                "protocol number",
                "ip proto",
            ),

            "ip_version": (
                "ip_version",
                "ip version",
                "ip version number",
            ),

            "igmp_type": (
                "igmp_type",
                "igmp type",
            ),

            "application_protocol_hint": (
                "application_protocol_hint",
                "application protocol hint",
                "app_protocol_hint",
            ),
        }

        result = {}

        for field, possible_names in aliases.items():

            result[field] = next(
                (
                    lookup[self.normalize_column(name)]
                    for name in possible_names
                    if self.normalize_column(name) in lookup
                ),
                None,
            )

        return result

    # ============================================================
    # 6. APPLICATION PROTOCOL HINTS
    # ============================================================

    def _application_protocol_hint(self, row, columns):

        hint_column = columns.get(
            "application_protocol_hint"
        )

        if hint_column is not None:

            value = row[hint_column]

            if value is not None:

                try:
                    if not pd.isna(value):
                        text = str(value).strip()

                        if text:
                            return text.upper()

                except (TypeError, ValueError):
                    pass

        protocol = self._resolve_protocol(
            row,
            columns,
        )

        src_port_column = columns.get("src_port")
        dst_port_column = columns.get("dst_port")

        src_port = (
            self._safe_int(row[src_port_column])
            if src_port_column is not None else None
        )

        dst_port = (
            self._safe_int(row[dst_port_column])
            if dst_port_column is not None else None
        )

        # UDP/443 is a QUIC candidate, not proof of QUIC.
        if (
            protocol == "UDP"
            and (src_port == 443 or dst_port == 443)
        ):
            return "QUIC_CANDIDATE"

        return ""

    # ============================================================
    # 7. INFRASTRUCTURE RECOGNITION
    # ============================================================

    def _infrastructure_signature(self, row, columns):

        required = (
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "packet_count",
        )

        if any(columns.get(name) is None for name in required):
            return None

        src_ip = self._normalize_ip(
            row[columns["src_ip"]]
        )

        dst_ip = self._normalize_ip(
            row[columns["dst_ip"]]
        )

        src_port = self._safe_int(
            row[columns["src_port"]]
        )

        dst_port = self._safe_int(
            row[columns["dst_port"]]
        )

        packet_count = self._safe_int(
            row[columns["packet_count"]]
        )

        if packet_count is None or packet_count < 1:
            return None

        protocol = self._resolve_protocol(
            row,
            columns,
        )

        igmp_type_column = columns.get("igmp_type")

        igmp_type = (
            self._safe_int(row[igmp_type_column])
            if igmp_type_column is not None else None
        )

        # --------------------------------------------------------
        # DHCP DISCOVER
        # --------------------------------------------------------

        if (
            protocol == "UDP"
            and src_ip == "0.0.0.0"
            and dst_ip == "255.255.255.255"
            and src_port == 68
            and dst_port == 67
            and packet_count <= 10
        ):

            return "DHCP Discover broadcast"

        # --------------------------------------------------------
        # SSDP
        # --------------------------------------------------------

        if (
            protocol == "UDP"
            and dst_ip == "239.255.255.250"
            and dst_port == 1900
            and self._is_local_source(src_ip)
            and packet_count <= 20
        ):

            return "SSDP local multicast discovery"

        # --------------------------------------------------------
        # mDNS
        # --------------------------------------------------------

        mdns_destinations = {
            "224.0.0.251",
            "ff02::fb",
        }

        if (
            protocol == "UDP"
            and src_port == 5353
            and dst_port == 5353
            and dst_ip in mdns_destinations
            and self._is_local_source(src_ip)
            and packet_count <= 20
        ):

            return "mDNS local multicast discovery"

        # --------------------------------------------------------
        # IGMP
        # --------------------------------------------------------

        if (
            protocol == "IGMP"
            and dst_ip == "224.0.0.22"
            and self._is_local_source(src_ip)
            and packet_count <= 20
            and igmp_type in (None, 0x22)
        ):

            if igmp_type == 0x22:
                return "IGMPv3 multicast membership report"

            return "IGMP multicast membership report"

        return None

    # ============================================================
    # 8. HYBRID DECISION ENGINE
    # ============================================================

    def predict(self, frame):

        output_columns = [

            "rf_attack_probability",
            "xgb_attack_probability",
            "isolation_forest_anomaly",

            "hybrid_status",
            "severity",
            "explanation",

            "traffic_category",
            "infrastructure_reason",
            "application_protocol_hint",

            "normalized_protocol",
            "model_protocol_supported",
            "model_ip_version_supported",
            "model_input_supported",
            "model_protocol_reason",
        ]

        if frame.empty:

            return pd.DataFrame(
                columns=output_columns,
                index=frame.index,
            )

        # --------------------------------------------------------
        # A. Prepare features and metadata.
        # --------------------------------------------------------

        X = self._prepare_data(frame)

        metadata_columns = self._metadata_columns(frame)

        total_flows = len(frame)

        protocols = [
            self._resolve_protocol(
                frame.iloc[position],
                metadata_columns,
            )
            for position in range(total_flows)
        ]

        protocol_supported_mask = np.array(
            [
                protocol in self.SUPPORTED_PROTOCOLS
                for protocol in protocols
            ],
            dtype=bool,
        )

        ip_version_column = metadata_columns.get("ip_version")
        if ip_version_column is None:
            # CIC-IDS2017's supplied feature CSVs are IPv4 datasets and do
            # not necessarily carry an IP-version metadata column.
            ip_versions = [4] * total_flows
        else:
            ip_versions = [
                self._safe_int(frame.iloc[position][ip_version_column])
                for position in range(total_flows)
            ]

        ip_version_supported_mask = np.array(
            [version == 4 for version in ip_versions],
            dtype=bool,
        )

        # The serialized models were trained on IPv4 CIC-IDS2017 flows.
        # Keep IPv6 flows in the flow table, but never send them to these models.
        supported_mask = protocol_supported_mask & ip_version_supported_mask

        supported_positions = np.flatnonzero(
            supported_mask
        )

        unsupported_positions = np.flatnonzero(
            ~supported_mask
        )

        # --------------------------------------------------------
        # B. Initialize prediction arrays.
        #
        # Unsupported flows retain NaN probabilities and None
        # anomaly values because no ML inference is performed.
        # --------------------------------------------------------

        rf_prob = np.full(
            total_flows,
            np.nan,
            dtype=float,
        )

        xgb_prob = np.full(
            total_flows,
            np.nan,
            dtype=float,
        )

        iso_anomaly = np.full(
            total_flows,
            None,
            dtype=object,
        )

        # --------------------------------------------------------
        # C. Run models ONLY on IPv4 TCP/UDP flows.
        # --------------------------------------------------------

        logger.debug(
            "Model-scope validation: total=%s supported=%s out_of_scope=%s",
            total_flows, len(supported_positions), len(unsupported_positions),
        )

        if len(unsupported_positions) > 0:

            logger.debug("Out-of-scope flows bypass all ML models.")

        if len(supported_positions) > 0:

            X_supported = X.iloc[
                supported_positions
            ]

            logger.debug("Running Random Forest")

            rf_prob[supported_positions] = (
                self._attack_probability(
                    self.rf,
                    X_supported,
                    self.rf_attack_index,
                )
            )

            logger.debug("Running XGBoost")

            xgb_prob[supported_positions] = (
                self._attack_probability(
                    self.xgb,
                    X_supported,
                    self.xgb_attack_index,
                )
            )

            logger.debug("Running Isolation Forest")

            iso_raw = self.iso.predict(
                X_supported
            )

            iso_anomaly[supported_positions] = (
                iso_raw == -1
            )

        else:

            logger.debug("No supported flows; skipping model inference.")

        # --------------------------------------------------------
        # D. Prepare result containers.
        # --------------------------------------------------------

        statuses = []
        severities = []
        explanations = []

        traffic_categories = []
        infrastructure_reasons = []
        application_hints = []

        protocol_reasons = []

        # --------------------------------------------------------
        # E. Classify each flow.
        # --------------------------------------------------------

        for position in range(total_flows):

            row = frame.iloc[position]

            protocol = protocols[position]

            supported = bool(
                supported_mask[position]
            )

            app_hint = self._application_protocol_hint(
                row,
                metadata_columns,
            )

            application_hints.append(
                app_hint
            )

            infrastructure_reason = (
                self._infrastructure_signature(
                    row,
                    metadata_columns,
                )
            )

            # ----------------------------------------------------
            # OUTSIDE MODEL SCOPE
            #
            # Never classify unscored traffic as BENIGN.
            # Never use model predictions for unsupported inputs.
            # ----------------------------------------------------

            protocol_supported = bool(
                protocol_supported_mask[position]
            )
            ip_version = ip_versions[position]
            ip_version_supported = bool(
                ip_version_supported_mask[position]
            )

            if not supported:

                if not protocol_supported:
                    if protocol == "UNKNOWN":
                        reason = (
                            "Protocol metadata is missing or unrecognized. "
                            "TCP/UDP model compatibility cannot be verified."
                        )
                    else:
                        reason = (
                            f"Protocol {protocol} is outside the trained "
                            "TCP/UDP model scope."
                        )
                elif ip_version is None:
                    reason = (
                        "IP version metadata is missing or invalid. "
                        "Model compatibility cannot be verified."
                    )
                else:
                    reason = (
                        f"IPv{ip_version} flow retained for monitoring but "
                        "not evaluated: the supplied CIC-IDS2017 models "
                        "were trained on IPv4 traffic."
                    )

                protocol_reasons.append(reason)

                statuses.append("UNSUPPORTED_MODEL_SCOPE")
                severities.append("NOT_EVALUATED")

                if infrastructure_reason:
                    traffic_categories.append("INFRASTRUCTURE")
                    infrastructure_reasons.append(infrastructure_reason)
                    explanations.append(
                        f"Recognized {infrastructure_reason}. {reason} "
                        "No ML inference was performed."
                    )
                else:
                    traffic_categories.append("UNSUPPORTED")
                    infrastructure_reasons.append("")
                    explanations.append(
                        f"{reason} No ML inference was performed."
                    )

                continue

            # ----------------------------------------------------
            # SUPPORTED PROTOCOL
            # ----------------------------------------------------

            protocol_reasons.append("")

            rf = float(
                rf_prob[position]
            )

            xgb = float(
                xgb_prob[position]
            )

            anomaly = bool(
                iso_anomaly[position]
            )

            rf_attack = rf >= 0.5
            xgb_attack = xgb >= 0.5

            # ----------------------------------------------------
            # INFRASTRUCTURE TRAFFIC
            # ----------------------------------------------------

            if infrastructure_reason:

                traffic_categories.append(
                    "INFRASTRUCTURE"
                )

                infrastructure_reasons.append(
                    infrastructure_reason
                )

                strong_rf = (
                    rf >= self.infrastructure_alert_threshold
                )

                strong_xgb = (
                    xgb >= self.infrastructure_alert_threshold
                )

                if strong_rf and strong_xgb:

                    statuses.append("ATTACK")
                    severities.append("HIGH")

                    explanations.append(
                        f"{infrastructure_reason} signature detected, "
                        "but both supervised models produced strong "
                        "attack scores. Retaining the ATTACK alert."
                    )

                elif strong_rf or strong_xgb:

                    statuses.append("REVIEW")
                    severities.append("MEDIUM")

                    explanations.append(
                        f"{infrastructure_reason} signature detected, "
                        "but at least one supervised model produced "
                        "a strong attack score. Manual investigation "
                        "is recommended."
                    )

                else:

                    statuses.append("BENIGN")
                    severities.append("INFO")

                    explanations.append(
                        f"Recognized {infrastructure_reason}. "
                        "Classified as routine infrastructure traffic "
                        "for triage. No strong supervised attack "
                        "evidence was detected."
                    )

                continue

            # ----------------------------------------------------
            # GENERAL TCP/UDP TRAFFIC
            # ----------------------------------------------------

            traffic_categories.append(
                "GENERAL"
            )

            infrastructure_reasons.append(
                ""
            )

            hint_prefix = (
                "UDP/443 traffic (QUIC candidate). "
                if app_hint == "QUIC_CANDIDATE"
                else ""
            )

            if rf_attack and xgb_attack:

                statuses.append("ATTACK")
                severities.append("HIGH")

                explanations.append(
                    hint_prefix
                    + "Random Forest and XGBoost both predict an attack."
                )

            elif rf_attack or xgb_attack:

                statuses.append("REVIEW")
                severities.append("MEDIUM")

                explanations.append(
                    hint_prefix
                    + "Supervised models disagree. "
                    "Investigation required."
                )

            elif anomaly:

                statuses.append("ANOMALY_REVIEW")
                severities.append("LOW")

                explanations.append(
                    hint_prefix
                    + "Supervised models predict benign, "
                    "but Isolation Forest detects an anomaly."
                )

            else:

                statuses.append("BENIGN")
                severities.append("INFO")

                explanations.append(
                    hint_prefix
                    + "No model raised a detection alert."
                )

        # --------------------------------------------------------
        # F. Return complete results.
        # --------------------------------------------------------

        return pd.DataFrame(
            {

                "rf_attack_probability": rf_prob,

                "xgb_attack_probability": xgb_prob,

                "isolation_forest_anomaly": iso_anomaly,

                "hybrid_status": statuses,

                "severity": severities,

                "explanation": explanations,

                "traffic_category": traffic_categories,

                "infrastructure_reason": infrastructure_reasons,

                "application_protocol_hint": application_hints,

                "normalized_protocol": protocols,

                "model_protocol_supported": protocol_supported_mask,

                "model_ip_version_supported": ip_version_supported_mask,

                "model_input_supported": supported_mask,

                "model_protocol_reason": protocol_reasons,

            },
            index=frame.index,
        )
