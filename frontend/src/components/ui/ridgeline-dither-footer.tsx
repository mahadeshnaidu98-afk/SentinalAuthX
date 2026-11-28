import React from "react";
import { WaveFooter } from "@/components/common/WaveFooter";

export interface RidgelineDitherFooterProps {
  className?: string;
}

/**
 * RidgelineDitherFooter component representing the layered mountain-wave footer
 * with organic stipple/dither texture, continuous parallax drift, and cursor elevation tracking.
 */
export const RidgelineDitherFooter: React.FC<RidgelineDitherFooterProps> = ({ className }) => {
  return <WaveFooter className={className} />;
};

export default RidgelineDitherFooter;
