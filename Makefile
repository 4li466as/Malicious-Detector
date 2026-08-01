CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++14

# Windows specific socket linking
LDFLAGS = -lws2_32

TARGET = SecurityAnalyzer
SRCS = SecurityAnalyzer.cpp
OBJS = $(SRCS:.cpp=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(OBJS) $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET) *.exe
