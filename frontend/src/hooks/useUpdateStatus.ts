import { useQuery } from "@tanstack/react-query";

import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";

/**
 * Whether the branch this instance follows has new commits, for administrators. The backend asks
 * GitHub at most every few hours; this only reads its stored answer. Sidebar and top bar share it.
 */
export function useUpdateStatus() {
  const { user } = useAuth();
  const query = useQuery({
    queryKey: ["system-update-status"],
    queryFn: api.getUpdateStatus,
    enabled: Boolean(user?.is_admin),
    staleTime: 30 * 60_000,
    refetchInterval: 60 * 60_000,
    refetchOnWindowFocus: false,
    retry: false,
  });
  const updateAvailable = Boolean(user?.is_admin) && query.data?.state === "update_available";
  return { updateAvailable, status: query.data };
}
