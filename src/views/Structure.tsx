import StructureTables from "../components/StructureTables";
import { Loading, Panel } from "../components/ui";
import type { ViewProps } from "../lib/analysis";

export default function Structure({ data }: ViewProps) {
  return <Panel>{data.structure ? <StructureTables key={data.sessionId} results={data.structure} /> : <Loading />}</Panel>;
}
