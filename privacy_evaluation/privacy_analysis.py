import numpy as np
from os import path
from collections import Counter
from sklearn.cluster import DBSCAN
from sklearn.neighbors import NearestNeighbors
import math
import folium
from folium.plugins import HeatMap
import pandas as pd
import matplotlib.pyplot as plt

class Query():
    def __init__(self, lat, lon, timestamp, poi_type):
        self.lat = lat
        self.lon = lon
        self.timestamp = timestamp
        self.poi_type = poi_type


class User_Profile():
    def __init__(self, user_ip, top_interests, home_address, num_queries_home, work_address, num_queries_work, num_queries_other, commute_distance, colleagues, neighbours):
        self.user_ip = user_ip
        self.top_interests = top_interests
        self.home_address = home_address
        self.num_queries_home = num_queries_home
        self.work_address = work_address
        self.num_queries_work = num_queries_work
        self.num_queries_other = num_queries_other
        self.commute_distance = commute_distance
        self.colleagues = colleagues
        self.neighbours = neighbours

    def __str__(self):
        # Convert top_interests to a formatted string
        top_interests_str = ', '.join([f"{interest} (Queries: {num_queries})" for interest, num_queries in self.top_interests])

        return (f"User Profile:\n"
                f"IP Address: {self.user_ip}\n"
                f"Top Interests: {top_interests_str}\n"
                f"Home Address: {self.home_address}\n"
                f"Number of Queries from Home: {self.num_queries_home}\n"
                f"Work Address: {self.work_address}\n"
                f"Number of Queries from Work: {self.num_queries_work}\n"
                f"Number of other Queries: {self.num_queries_other}\n"
                f"Commute Distance: {self.commute_distance} m\n"
                f"Possible Colleagues: {', '.join(self.colleagues)}\n"
                f"Possible Neighbors: {', '.join(self.neighbours)}")


def dist(p1, p2):
    lat1 = p1[0]
    lon1 = p1[1]
    lat2= p2[0]
    lon2 = p2[1]
    # Convert latitude and longitude from degrees to radians
    lat1_rad = math.radians(lat1)
    lon1_rad = math.radians(lon1)
    lat2_rad = math.radians(lat2)
    lon2_rad = math.radians(lon2)

    # Haversine formula
    delta_lat = lat2_rad - lat1_rad
    delta_lon = lon2_rad - lon1_rad

    a = math.sin(delta_lat / 2)**2 + math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(delta_lon / 2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

    # Radius of the Earth in meters
    R = 6371000  # meters
    distance = R * c

    return distance

def load_querie_data(file_name):
    cwd = path.dirname(__file__)
    # Load the data from the CSV file
    dat = np.loadtxt(path.join(cwd, file_name), delimiter=" ", dtype=object, skiprows=1)
    
    # Extract the relevant columns
    ip_addresses = dat[:, 0].astype(str)
    latitudes = dat[:, 1].astype(float)
    longitudes = dat[:, 2].astype(float)
    timestamps = dat[:, 3].astype(float)
    poi_types = dat[:, 4].astype(str)

    return ip_addresses, latitudes, longitudes, timestamps, poi_types

def is_within_working_hours(timestamp):
    # Checks wheter a timestamp is within working hours (09:00 to 17:00) and during the weekdays

    # Calculate the day of the week and the hour of the day
    day_of_week = int(timestamp // 24)  # 0 = Monday, 1 = Tuesday, ..., 4 = Friday
    hour_of_day = timestamp % 24

    # Check if the day is a weekday (Monday to Friday)
    if day_of_week <= 4 or (day_of_week >= 7 and day_of_week <= 11):  # 0 to 4 are weekdays, 7 to 11 are weekdays
        # Check if the hour is within working hours (09:00 to 17:00)
        if 9 <= hour_of_day < 17:
            return True
    return False

def find_interests(queries_by_ip_address):
    interests_by_ip_address = dict()
    for ip, queries in queries_by_ip_address.items():
        # Extract the poi_types from the list of Query objects
        poi_types = [query.poi_type for query in queries]
        # Count occurrences of each poi_type
        poi_type_counts = Counter(poi_types)
        
        # Get the top 3 most common poi_types
        top_3_poi_types = poi_type_counts.most_common(3)

        # Add to dict
        interests_by_ip_address.update({ip : top_3_poi_types})
    
    # return top 3 interests by ip
    return interests_by_ip_address

def find_neighbors(coordinates_by_ip, n_neighbors=10, dist_threshold = 200):
    coords = []
    ip_list = []

    for ip, coordinates in coordinates_by_ip.items():
        coords.append(coordinates)
        ip_list.append(ip)

    coords = np.array(coords)

    # Use NearestNeighbors to find neighbors
    nbrs = NearestNeighbors(n_neighbors=n_neighbors + 1, algorithm='ball_tree', metric= dist).fit(coords)
    distances, indices = nbrs.kneighbors(coords)

    # Create a dictionary to store neighbors for each IP address
    neighbors_dict = dict()

    for i, ip in enumerate(ip_list):
        # Get the indices of the neighbors (excluding the first one, which is the point itself)
        neighbor_indices = indices[i][1:]  # Skip the first index (itself)
        neighbor_distances = distances[i][1:]  # Corresponding distances

        for j, neighbor_index in enumerate(neighbor_indices):
            if neighbor_distances[j] < dist_threshold:
                neighbor_ips = ip_list[neighbor_index]
                neighbors_dict.setdefault(str(ip), []).append(neighbor_ips)
    return neighbors_dict

def find_largest_cluster_center_and_num_queries(queries):
    if len(queries) < 2:
        return None  # Not enough points to form a cluster

    # Create a list of coordinates
    list_coords = [(query.lat, query.lon) for query in queries]

    # Convert data to a NumPy array for clustering
    coords = np.array(list_coords)
    
    # Perform DBSCAN clustering
    clustering = DBSCAN(eps=0.1, min_samples=2).fit(coords)
    
    # Find the largest cluster
    labels, counts = np.unique(clustering.labels_, return_counts=True)
    largest_cluster_label = labels[np.argmax(counts[counts >= 0])]  # Ignore noise (-1)
    
    if largest_cluster_label == -1:
        return None  # No clusters found

    # Get the coordinates of the largest cluster
    largest_cluster_coords = coords[clustering.labels_ == largest_cluster_label]

    # Get number of queries form the largest cluster
    number_queries = len(largest_cluster_coords)
    
    # Calculate the center of the largest cluster
    center = np.mean(largest_cluster_coords, axis=0)
    return center, number_queries

def find_position_info(queries_by_ip_address):
    # returns: home and work address, the number of queries made at home, at the workspace and at other places, commute distance

    position_info_by_ip = dict()

    for ip, queries in queries_by_ip_address.items():
        working_queries = []
        other_queries = []

        for query in queries:
            # Use the existing function to check if the query is during working hours
            if is_within_working_hours(query.timestamp):
                working_queries.append(query)
            else:
                other_queries.append(query)

        # Find the center of the largest cluster for working queries
        working_center, number_work_queries = find_largest_cluster_center_and_num_queries(working_queries)
        home_center, number_home_queries = find_largest_cluster_center_and_num_queries(other_queries)

        # Calculate number of queries not made at work or home
        total_number_queries = len(queries)
        number_other_queries = total_number_queries - number_home_queries + number_work_queries

        # Calculate commute distance
        commute_distance = int(dist(working_center, home_center))

        # Store the categorized queries in the respective dictionaries
        position_info_by_ip.update({ip : ((working_center, number_work_queries), (home_center, number_home_queries), number_other_queries, commute_distance)})


        # Print the results
        #print("commute dist:", commute_distance)
        #print("number of queries from work:", number_home_queries)
        #print("number of queries not from home or work", total_number_queries - number_home_queries + number_work_queries)
        
    return position_info_by_ip

def print_results_to_file(user_profiles, file_to_write = 'privacy_evaluation_results.txt'):
    # Calculate general statistics
    interest_counter = Counter()
    total_queries_home = 0
    total_queries_work = 0
    total_neighbours = 0
    total_colleagues = 0
    total_commute_distance = 0.0

    for user in user_profiles:
        # Count interests
        for interest, num_queries in user.top_interests:
            interest_counter[interest] += num_queries
        
        # Sum up queries and other statistics
        total_queries_home += user.num_queries_home
        total_queries_work += user.num_queries_work
        total_neighbours += len(user.neighbours)
        total_colleagues += len(user.colleagues)
        total_commute_distance += user.commute_distance

    # Calculate averages
    average_queries_home = total_queries_home / len(user_profiles)
    average_queries_work = total_queries_work / len(user_profiles)
    average_neighbours = total_neighbours / len(user_profiles)
    average_colleagues = total_colleagues / len(user_profiles)
    average_commute_distance = total_commute_distance / len(user_profiles)

    # Find the top overall interest
    top_overall_interest = interest_counter.most_common(1)


    # Open the file in write mode
    with open(file_to_write, 'w') as file:
        # General statistics
        file.write("General Statistics:" + '\n')
        file.write(f"Top Overall Interest: {top_overall_interest[0][0]} (Queries: {top_overall_interest[0][1]}) \n" if top_overall_interest else "No interests found.")
        file.write(f"Average Number of Queries from Home: {average_queries_home:.2f}"+ '\n')
        file.write(f"Average Number of Queries from Work: {average_queries_work:.2f}"+ '\n')
        file.write(f"Average Number of Possible Neighbours: {average_neighbours:.2f}"+ '\n')
        file.write(f"Average Number of Possible Colleagues: {average_colleagues:.2f}"+ '\n')
        file.write(f"Average Commute Distance: {average_commute_distance:.2f} m"+ '\n\n')


        # Write all user profiles to privacy_evaluation_results.txt
        for i in range(len(user_profiles)):  # Ensure we don't exceed the list length
            file.write(str(user_profiles[i]) + '\n\n')  # Write each user profile and add a newline for readability
    


def attack(file_name, result_file):

    ip_addresses, latitudes, longitudes, timestamps, poi_types= load_querie_data(file_name)
    # group by ip address
    queries_by_ip_address = dict()
    for ip, lat, lon, timestamp, poi_type in zip(ip_addresses, latitudes, longitudes, timestamps, poi_types):
        queries_by_ip_address.setdefault(ip, []).append(Query(lat, lon, timestamp, poi_type))
    
    # Find interests and position infos
    interests_by_ip_address = find_interests(queries_by_ip_address)
    position_info_by_ip = find_position_info(queries_by_ip_address)

    # Find neighbours and colleagues
    work_coordinates_by_ip = {ip : entry[0][0] for ip, entry in position_info_by_ip.items()}
    home_cooridnates_by_ip = {ip : entry[1][0] for ip, entry in position_info_by_ip.items()}

    neighbors_dict = find_neighbors(home_cooridnates_by_ip)
    colleague_dict = find_neighbors(work_coordinates_by_ip)

    # Create user profiles
    user_profiles = [User_Profile(ip, 
    interests_by_ip_address[ip], 
    home_cooridnates_by_ip[ip], 
    position_info_by_ip[ip][1][1], 
    work_coordinates_by_ip[ip], 
    position_info_by_ip[ip][0][1],
    position_info_by_ip[ip][2],
    position_info_by_ip[ip][3],
    colleague_dict.get(ip, []),
    neighbors_dict.get(ip, [])
    ) for ip, value in queries_by_ip_address.items()]

    # Print results to file
    print_results_to_file(user_profiles, result_file + ".txt")

    # Create heatmap of home/work addresses
    work_coordinates = []
    home_coordinates = []

    for ip, coords in work_coordinates_by_ip.items():
        work_coordinates.append(coords)
    for ip, coords in home_cooridnates_by_ip.items():
        home_coordinates.append(coords)



    # Create a heat map for home addresses
    home_map = folium.Map(location=[46.5443257, 6.60196786], zoom_start=10)
    HeatMap(home_coordinates).add_to(home_map)
    home_map.save(result_file +"_home_heatmap.html")

    # Create a heat map for work addresses
    work_map = folium.Map(location=[46.5443257, 6.60196786], zoom_start=10)
    HeatMap(work_coordinates).add_to(work_map)
    work_map.save(result_file + "_work_heatmap.html")


    return user_profiles


def defense(input_file, output_file, scale=0.004):
    # Read the original CSV file
    df = pd.read_csv(input_file, sep=' ')

    # Store original lat and lon for distance calculation
    original_lat = df['lat'].copy()
    original_lon = df['lon'].copy()

    # Function to add Laplace noise
    def add_noise(value):
        noise = np.random.laplace(0, scale)
        return value + noise

    # Apply Laplace noise to latitude and longitude
    df['lat'] = df['lat'].apply(add_noise)
    df['lon'] = df['lon'].apply(add_noise)

    # Calculate average distance
    total_distance = 0
    num_points = len(df)

    for i in range(num_points):
        original_point = (original_lat.iloc[i], original_lon.iloc[i])
        noisy_point = (df['lat'].iloc[i], df['lon'].iloc[i])
        total_distance += dist(original_point, noisy_point)

    average_distance = total_distance / num_points if num_points > 0 else 0

    

    # Write the modified DataFrame to a new CSV file
    df.to_csv(output_file, index=False, sep=' ')

    return average_distance


def compare(user_profiles, user_profiles_perturbated):
    # Compare estimate of home and work address with the original vs perturbated dataset

    # Create list of home/work coords for both the user_profiles
    work_coordinates = []
    home_coordinates = []

    work_coordinates_perturbated = []
    home_coordinates_perturbated = []

    for user, perturbated_user in zip(user_profiles, user_profiles_perturbated):
        work_coordinates.append(user.work_address)
        home_coordinates.append(user.home_address)
        work_coordinates_perturbated.append(perturbated_user.work_address)
        home_coordinates_perturbated.append(perturbated_user.home_address)

    # Calculate average distance of home/work coordinate estimates
    dist_home_estimates = 0
    dist_work_estimates = 0

    for work_coords, home_coords, work_perturbated_coords, home_perturbated_coords in zip(work_coordinates, home_coordinates, work_coordinates_perturbated, home_coordinates_perturbated):
        dist_home_estimates += dist(home_coords, home_perturbated_coords)
        dist_work_estimates += dist(work_coords, work_perturbated_coords)
    
    average_dist_home = dist_home_estimates / len(user_profiles)
    average_dist_work = dist_work_estimates / len(user_profiles)

    return average_dist_home, average_dist_work
    # print comparison
    #print("Comparison of attack with and without input perturbation")
    #print(f"Average distance after adding noise: {average_distance:.2f} meters")
    #print(f"Average distance of home address estimate: {average_dist_home:.2f} meters")
    #print(f"Average distance of work address estimate: {average_dist_work:.2f} meters")





scales = np.arange(0.001, 0.011, 0.001)  # Scale values from 0.001 to 0.01
average_distances = []
average_home_distances = []
average_work_distances = []

# Run the attack on the original dataset
user_profiles = attack("queries.csv", "privacy_evaluation_results")

for scale in scales:
    # Apply defense with the current scale
    output_file = f'queries_perturbated_scale_{scale:.3f}.csv'
    average_dist_perturbation = defense('queries.csv', output_file, scale)
    
    # Run the attack on the perturbed dataset
    user_profiles_perturbated = attack(output_file, f"privacy_evaluation_results_perturbated_scale_{scale:.3f}")
    
    # Compare the original and perturbed user profiles
    avg_home_dist, avg_work_dist = compare(user_profiles, user_profiles_perturbated)
    
    # Store the results
    average_distances.append(average_dist_perturbation)
    average_home_distances.append(avg_home_dist)
    average_work_distances.append(avg_work_dist)

# Plotting the results
plt.figure(figsize=(10, 6))
plt.plot(scales, average_distances, label='Average of individual points\' perturbation distances', marker='o')
plt.plot(scales, average_home_distances, label='Average of home estimates\' perturbation distances', marker='o')
plt.plot(scales, average_work_distances, label='Average of work estimates\' perturbation distances', marker='o')
plt.title('Effect of Laplace Noise Scale on Privacy-Utility Trade-off')
plt.xlabel('Laplace Noise Scale')
plt.ylabel('Average Distance (meters)')
plt.legend()
plt.grid()

# Save the plot to a file
plt.savefig('distance_estimates_plot.png')  # Save as PNG
plt.close()  # Close the figure to free up memory