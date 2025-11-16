from odps.udf import BaseUDAF
from odps.udf import annotate
from odps.distcache import get_cache_archive

def include_package_path(res_name):
    import os, sys
    archive_files = get_cache_archive(res_name)
    dir_names = sorted([os.path.dirname(os.path.normpath(f.name)) for f in archive_files
                       if '.dist_info' not in f.name], key=lambda v: len(v))
    sys.path.append(os.path.dirname(dir_names[0]))


@annotate('double->double')
class TrafficDropThreshold(BaseUDAF):

    def __init__(self):        
        include_package_path('scikit_learn.zip')
        include_package_path('scipy-new.zip')
    
    def new_buffer(self):
        return []
    
    def iterate(self, buffer, value):
        if value is not None and value > 0:
            buffer.append([1.0, value])
    
    def merge(self, buffer, pbuffer):
        buffer += pbuffer
    
    def terminate(self, buffer):
        import numpy as np
        from sklearn.cluster import KMeans

        if buffer is None or len(buffer) < 500:
            return 0.0
        
        sse_list = []
        centroid_list = []
        label_list = []
        model_data = np.array(buffer)
        for i in range(3, 6):
            kmeans = KMeans(i, init='k-means++')
            kmeans.fit(model_data)
            centroid_list.append(kmeans.cluster_centers_)
            label_list.append(kmeans.labels_)
            sse_list.append(kmeans.inertia_)
        elbow_index = 0
        for i in range(1, len(sse_list) - 1):
            if sse_list[i-1] - sse_list[i] >= sse_list[i] - sse_list[i+1]:
                elbow_index = i
                break
        best_k, centroids, labels = elbow_index + 3, centroid_list[elbow_index], label_list[elbow_index]
        asc_index = np.argsort(centroids[:, 1])

        for index in asc_index:
            cluster_points = model_data[labels == index, 1]
            if len(cluster_points) > len(buffer)/(best_k*8):
                return float(np.percentile(cluster_points, 5))
        
        return 0.0
        # if len(data_threshold_list) < 20:
        #     return "fault" + ":" + str(data_threshold_list) + ":" + str(centroids) + ":" + str(min_row_index)

        # threshold = np.percentile(data_threshold_list, 50)

        #return str(threshold)